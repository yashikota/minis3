package handler

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

// The Go XML decoder discards unknown children, overwrites duplicates, and
// conflates absent and zero values. Validate those distinctions on input,
// keeping the backend model independent of the XML schema.
var lifecycleChildren = map[string]string{
	"LifecycleConfiguration":         "Rule",
	"Rule":                           "ID Prefix Filter Status Expiration Transition NoncurrentVersionTransition NoncurrentVersionExpiration AbortIncompleteMultipartUpload",
	"Filter":                         "Prefix Tag And ObjectSizeGreaterThan ObjectSizeLessThan",
	"And":                            "Prefix Tag ObjectSizeGreaterThan ObjectSizeLessThan",
	"Tag":                            "Key Value",
	"Expiration":                     "Date Days ExpiredObjectDeleteMarker",
	"Transition":                     "Date Days StorageClass",
	"NoncurrentVersionExpiration":    "NoncurrentDays NewerNoncurrentVersions",
	"NoncurrentVersionTransition":    "NoncurrentDays NewerNoncurrentVersions StorageClass",
	"AbortIncompleteMultipartUpload": "DaysAfterInitiation",
}

type lifecycleElement struct {
	name     string
	children map[string]int
	count    int
}

func (e *lifecycleElement) add(name string) bool {
	if !strings.Contains(" "+lifecycleChildren[e.name]+" ", " "+name+" ") {
		return false
	}
	if e.children == nil {
		e.children = map[string]int{}
	}
	e.count++
	e.children[name]++
	return e.children[name] == 1 || e.name == "LifecycleConfiguration" ||
		e.name == "Rule" && (name == "Transition" || name == "NoncurrentVersionTransition") ||
		e.name == "And" && name == "Tag"
}

func (e lifecycleElement) valid(rule *backend.LifecycleRule, parent lifecycleElement) bool {
	c := e.children
	switch e.name {
	case "LifecycleConfiguration":
		return e.count > 0 && e.count <= 1000
	case "Rule":
		return c["Prefix"]+c["Filter"] == 1 && c["Status"] == 1
	case "Filter":
		rule.Filter.PrefixSet = c["Prefix"] != 0
		rule.Filter.GreaterThanSet = c["ObjectSizeGreaterThan"] != 0
		rule.Filter.LessThanSet = c["ObjectSizeLessThan"] != 0
		return e.count <= 1
	case "And":
		rule.Filter.And.PrefixSet = c["Prefix"] != 0
		rule.Filter.And.GreaterThanSet = c["ObjectSizeGreaterThan"] != 0
		rule.Filter.And.LessThanSet = c["ObjectSizeLessThan"] != 0
		return e.count >= 2
	case "Tag":
		return e.count == 2
	case "Expiration":
		rule.Expiration.MarkerSet = c["ExpiredObjectDeleteMarker"] != 0
		return e.count == 1 && (c["Date"] == 0 || rule.Expiration.Date != "")
	case "Transition":
		t := &rule.Transition[parent.children[e.name]-1]
		t.DaysSet = c["Days"] != 0
		return e.count == 2 && c["StorageClass"] == 1 && (t.DaysSet || t.Date != "")
	case "NoncurrentVersionTransition":
		t := &rule.NoncurrentVersionTransition[parent.children[e.name]-1]
		t.DaysSet = c["NoncurrentDays"] != 0
		t.NewerSet = c["NewerNoncurrentVersions"] != 0
		return t.DaysSet && c["StorageClass"] == 1
	case "NoncurrentVersionExpiration":
		rule.NoncurrentVersionExpiration.NewerSet = c["NewerNoncurrentVersions"] != 0
		return c["NoncurrentDays"] == 1
	case "AbortIncompleteMultipartUpload":
		return e.count == 1
	}
	return true
}

func validateLifecycleXML(body []byte, cfg *backend.LifecycleConfiguration) *configurationError {
	if len(cfg.Rules) == 0 || len(cfg.Rules) > 1000 {
		return malformedConfig
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	var stack []lifecycleElement
	var rule *backend.LifecycleRule
	rootSeen := false
	for {
		tok, err := d.Token()
		if err != nil {
			if err == io.EOF && len(stack) == 0 {
				return nil
			}
			return malformedConfig
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) == 0 {
				if rootSeen || t.Name.Local != "LifecycleConfiguration" {
					return malformedConfig
				}
				rootSeen = true
			} else {
				parent := &stack[len(stack)-1]
				if !parent.add(t.Name.Local) {
					if parent.name == "And" && t.Name.Local == "Prefix" {
						return invalidLifecycle("An And operator may only contain one 'Prefix'.")
					}
					return malformedConfig
				}
				if t.Name.Local == "Rule" {
					rule = &cfg.Rules[parent.count-1]
				}
			}
			stack = append(stack, lifecycleElement{name: t.Name.Local})
		case xml.CharData:
			if (len(stack) == 0 || lifecycleChildren[stack[len(stack)-1].name] != "") &&
				len(bytes.TrimSpace(t)) > 0 {
				return malformedConfig
			}
		case xml.EndElement:
			element := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			var parent lifecycleElement
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			if !element.valid(rule, parent) {
				return malformedConfig
			}
		}
	}
}
