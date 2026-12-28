package handler

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

// decodeAWSChunkedBody decodes AWS chunked transfer encoding from the request body.
// AWS chunked format: <chunk-size in hex>;chunk-signature=<signature>\r\n<data>\r\n...0;chunk-signature=<sig>\r\n\r\n
func decodeAWSChunkedBody(body io.Reader) ([]byte, error) {
	data, _, err := decodeAWSChunkedBodyWithTrailer(body)
	return data, err
}

// decodeAWSChunkedBodyWithTrailer also returns the trailing headers sent after
// the last chunk, such as x-amz-checksum-crc32.
func decodeAWSChunkedBodyWithTrailer(body io.Reader) ([]byte, http.Header, error) {
	return (&chunkedReader{r: body, trailer: http.Header{}}).decode()
}

func (reader *chunkedReader) decode() ([]byte, http.Header, error) {
	var result bytes.Buffer

	for {
		chunk, err := reader.readChunk()
		if err != nil {
			if err == io.EOF {
				if reader.strict && !reader.final {
					return nil, nil, io.ErrUnexpectedEOF
				}
				break
			}
			return nil, nil, err
		}
		result.Write(chunk)
	}

	return result.Bytes(), reader.trailer, nil
}

type chunkedReader struct {
	signer        *chunkSigner
	strict, final bool
	r             io.Reader
	trailer       http.Header
}

func (cr *chunkedReader) readChunk() ([]byte, error) {
	// Read until we find \r\n which marks end of chunk header
	line, err := cr.readLine()
	if err != nil {
		return nil, err
	}

	// Parse chunk size (format: <hex-size>;chunk-signature=<sig>)
	// or just <hex-size> for simpler cases
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, io.EOF
	}

	// Extract size part (before semicolon if present)
	sizePart := line
	if idx := strings.Index(line, ";"); idx != -1 {
		sizePart = line[:idx]
	}

	size, err := strconv.ParseInt(sizePart, 16, 64)
	if err != nil {
		return nil, err
	}

	const maxChunkSize = 64 * 1024 * 1024 // 64 MiB
	if size < 0 || size > maxChunkSize {
		return nil, errors.New("chunk size exceeds maximum allowed")
	}

	if size == 0 {
		if cr.signer != nil && !cr.signer.verify(line, nil) {
			return nil, errSignatureDoesNotMatch
		}
		// Read trailing headers until empty line
		for {
			trailer, err := cr.readLine()
			if err != nil {
				if err == io.EOF {
					return nil, io.EOF
				}
				return nil, err
			}
			if strings.TrimSpace(trailer) == "" {
				if cr.strict {
					var extra [1]byte
					if _, err := io.ReadFull(cr.r, extra[:]); err != io.EOF {
						return nil, errMalformedTrailer
					}
				}
				cr.final = true
				break
			}
			name, value, ok := strings.Cut(trailer, ":")
			if cr.strict &&
				(!ok || name == "" || strings.TrimSpace(name) != name || cr.trailer.Values(name) != nil) {
				return nil, errMalformedTrailer
			}
			if ok && cr.trailer != nil {
				cr.trailer.Set(strings.TrimSpace(name), strings.TrimSpace(value))
			}
		}
		return nil, io.EOF
	}

	// Read chunk data
	data := make([]byte, size)
	_, err = io.ReadFull(cr.r, data)
	if err != nil {
		return nil, err
	}

	if cr.signer != nil && !cr.signer.verify(line, data) {
		return nil, errSignatureDoesNotMatch
	}
	delimiter, err := cr.readLine()
	if cr.strict && (err != nil || delimiter != "") {
		return nil, io.ErrUnexpectedEOF
	}

	return data, nil
}

func (cr *chunkedReader) readLine() (string, error) {
	var line bytes.Buffer
	buf := make([]byte, 1)

	for {
		n, err := cr.r.Read(buf)
		if err != nil {
			if err == io.EOF && line.Len() > 0 {
				return line.String(), nil
			}
			return "", err
		}
		if n == 0 {
			continue
		}

		if buf[0] == '\n' {
			result := line.String()
			// Remove trailing \r if present
			result = strings.TrimSuffix(result, "\r")
			return result, nil
		}
		line.WriteByte(buf[0])
	}
}

// isAWSChunkedEncoding checks if the request uses AWS chunked encoding.
func isAWSChunkedEncoding(contentEncoding string) bool {
	return strings.Contains(contentEncoding, "aws-chunked")
}

// validateContentMD5 checks a Content-MD5 header value against the request
// body. It returns an error code and message when the value is malformed
// (not base64 encoding 16 bytes: InvalidDigest) or does not match the body
// (BadDigest), and empty strings when valid.
func validateContentMD5(headerValue string, body []byte) (string, string) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(headerValue))
	if err != nil || len(decoded) != md5.Size {
		return "InvalidDigest", "The Content-MD5 you specified was invalid."
	}
	sum := md5.Sum(body)
	if !hmac.Equal(decoded, sum[:]) {
		return "BadDigest", "The Content-MD5 you specified did not match what we received."
	}
	return "", ""
}

func checkContentMD5(w http.ResponseWriter, r *http.Request, data []byte) bool {
	return checkContentMD5Format(w, r, data, false)
}

// PutObject reports the expected digest in hex, while subresources use base64.
func checkContentMD5Format(
	w http.ResponseWriter,
	r *http.Request,
	data []byte,
	hexExpected bool,
) bool {
	if _, present := r.Header["Content-Md5"]; present {
		v := r.Header.Get("Content-MD5")
		if code, msg := validateContentMD5(v, data); code != "" {
			detail := backend.ErrorResponse{Code: code, Message: msg}
			if code == "BadDigest" {
				sum := md5.Sum(data)
				detail.CalculatedDigest = base64.StdEncoding.EncodeToString(sum[:])
				detail.ExpectedDigest = v
				if hexExpected {
					raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
					detail.ExpectedDigest = hex.EncodeToString(raw)
				}
			} else {
				detail.ContentMD5 = &v
			}
			backend.WriteDetailedError(w, http.StatusBadRequest, detail)
			return false
		}
	}
	return true
}
