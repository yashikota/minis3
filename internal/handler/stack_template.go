package handler

import (
	"encoding/json"
	"errors"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Convert YAML short forms to their CloudFormation JSON equivalents before
// resolving parameters. Reject aliases and unrecognized tags.
func parseStackTemplate(body string, doc *stackTemplate) error {
	if len(body) > 51200 {
		return errors.New("template body exceeds 51200 bytes")
	}
	data := []byte(body)
	if !json.Valid(data) {
		var root yaml.Node
		if err := yaml.Unmarshal(data, &root); err != nil {
			return err
		}
		if err := expandStackTags(&root); err != nil {
			return err
		}
		var raw map[string]any
		if err := root.Decode(&raw); err != nil {
			return err
		}
		encoded, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		data = encoded
	}
	return json.Unmarshal(data, doc)
}

func expandStackTags(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		return errors.New("template aliases are unsupported")
	}
	for _, child := range n.Content {
		if err := expandStackTags(child); err != nil {
			return err
		}
	}
	if !strings.HasPrefix(n.Tag, "!") || strings.HasPrefix(n.Tag, "!!") {
		return nil
	}
	var key string
	value := *n
	value.Tag = "!!str"
	switch n.Tag {
	case "!Ref":
		key = "Ref"
	case "!Sub":
		key = "Fn::Sub"
	case "!GetAtt":
		key = "Fn::GetAtt"
		if err := value.Encode(strings.SplitN(n.Value, ".", 2)); err != nil {
			return err
		}
	default:
		return errors.New("unsupported template tag")
	}
	*n = yaml.Node{
		Kind:    yaml.MappingNode,
		Tag:     "!!map",
		Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, &value},
	}
	return nil
}
