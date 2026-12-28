package handler

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

var errMalformedTrailer = errors.New("invalid AWS chunk trailer")

const malformedTrailerMessage = "The request contained trailing data that was not well-formed or did not conform to our published schema."

// Each SigV4 streaming signature covers the previous signature and the current
// chunk's digest. The authenticated Authorization header supplies the seed.
type chunkSigner struct {
	key                   []byte
	date, scope, previous string
}

func newChunkSigner(r *http.Request) *chunkSigner {
	fields := authorizationFieldsV4(r.Header.Get("Authorization"))
	access, scope, _ := strings.Cut(fields["Credential"], "/")
	parts := strings.Split(scope, "/")
	secret, ok := lookupCredential(r, access)
	if !ok || len(parts) != 4 || parts[3] != "aws4_request" || fields["Signature"] == "" {
		return nil
	}
	return &chunkSigner{
		key:      getSignatureKey(secret, parts[0], parts[1], parts[2]),
		date:     r.Header.Get("x-amz-date"),
		scope:    scope,
		previous: fields["Signature"],
	}
}

func (s *chunkSigner) verify(line string, data []byte) bool {
	_, signature, ok := strings.Cut(line, ";chunk-signature=")
	if !ok {
		return false
	}
	sum := sha256.Sum256(data)
	expected := hmacSHA256Hex(
		s.key,
		strings.Join(
			[]string{
				"AWS4-HMAC-SHA256-PAYLOAD",
				s.date,
				s.scope,
				s.previous,
				sha256Hash(""),
				hex.EncodeToString(sum[:]),
			},
			"\n",
		),
	)
	if !hmac.Equal([]byte(signature), []byte(expected)) {
		return false
	}
	s.previous = signature
	return true
}

func validateTrailers(r *http.Request, reader *chunkedReader) error {
	signed := r.Header.Get("x-amz-content-sha256") == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	signature := reader.trailer.Get("x-amz-trailer-signature")
	if signed {
		reader.trailer.Del("x-amz-trailer-signature")
	}
	var names []string
	for _, name := range strings.Split(r.Header.Get("x-amz-trailer"), ",") {
		name = strings.TrimSpace(strings.ToLower(name))
		if name == "" {
			continue
		}
		if reader.trailer.Get(name) == "" {
			return errMalformedTrailer
		}
		names = append(names, name)
	}
	if len(reader.trailer) != len(names) ||
		(len(names) == 0 && strings.HasSuffix(r.Header.Get("x-amz-content-sha256"), "-TRAILER")) {
		return errMalformedTrailer
	}
	if signed {
		sort.Strings(names)
		var canonical strings.Builder
		for _, name := range names {
			canonical.WriteString(
				name + ":" + canonicalHeaderValue(reader.trailer.Get(name)) + "\n",
			)
		}
		s := reader.signer
		expected := hmacSHA256Hex(
			s.key,
			strings.Join(
				[]string{
					"AWS4-HMAC-SHA256-TRAILER",
					s.date,
					s.scope,
					s.previous,
					sha256Hash(canonical.String()),
				},
				"\n",
			),
		)
		if !hmac.Equal([]byte(expected), []byte(signature)) {
			return errSignatureDoesNotMatch
		}
	}
	return nil
}

func (h *Handler) readUploadPayload(
	w http.ResponseWriter,
	r *http.Request,
) ([]byte, http.Header, bool) {
	defer func() { _ = r.Body.Close() }()
	hash := r.Header.Get("x-amz-content-sha256")
	var data []byte
	var trailer http.Header
	var err error
	streaming := strings.HasPrefix(hash, "STREAMING-")
	if streaming || isAWSChunkedEncoding(r.Header.Get("Content-Encoding")) {
		length := r.Header.Get("x-amz-decoded-content-length")
		if streaming && length == "" {
			backend.WriteError(
				w,
				411,
				"MissingContentLength",
				"You must provide the Content-Length HTTP header.",
			)
			return nil, nil, false
		}
		reader := &chunkedReader{r: r.Body, trailer: http.Header{}, strict: streaming}
		if hash == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" ||
			hash == "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" {
			reader.signer = newChunkSigner(r)
			if reader.signer == nil {
				errSignatureDoesNotMatch.write(w, h.options.Ceph)
				return nil, nil, false
			}
		} else if streaming &&
			hash != "STREAMING-UNSIGNED-PAYLOAD-TRAILER" {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Unsupported streaming signature algorithm.",
			)
			return nil, nil, false
		}
		data, trailer, err = reader.decode()
		if err == nil && streaming {
			err = validateTrailers(r, reader)
		}
		switch {
		case err == errSignatureDoesNotMatch:
			errSignatureDoesNotMatch.write(w, h.options.Ceph)
			return nil, nil, false
		case err == errMalformedTrailer:
			backend.WriteError(w, 400, "MalformedTrailerError", malformedTrailerMessage)
			return nil, nil, false
		case streaming && (err != nil || length != strconv.Itoa(len(data))):
			backend.WriteError(
				w,
				400,
				"IncompleteBody",
				"You did not provide the number of bytes specified by the Content-Length HTTP header.",
			)
			return nil, nil, false
		}
	} else {
		data, err = h.hooks.readAll(r.Body)
	}
	if err != nil {
		backend.WriteError(w, 500, "InternalError", err.Error())
		return nil, nil, false
	}
	if len(hash) == sha256.Size*2 {
		sum := sha256.Sum256(data)
		computed := hex.EncodeToString(sum[:])
		if !strings.EqualFold(hash, computed) {
			backend.WriteDetailedError(
				w,
				400,
				backend.ErrorResponse{
					Code:                 "XAmzContentSHA256Mismatch",
					Message:              "The provided 'x-amz-content-sha256' header does not match what was computed.",
					ClientComputedSHA256: hash,
					ComputedSHA256:       computed,
				},
			)
			return nil, nil, false
		}
	}
	return data, trailer, true
}
