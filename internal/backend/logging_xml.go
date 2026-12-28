package backend

import "encoding/xml"

// encoding/xml resolves namespace prefixes on read, while S3 SDKs expect
// the literal xsi:type attribute on the response.
func (g *Grantee) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type raw Grantee
	if err := d.DecodeElement((*raw)(g), &start); err != nil {
		return err
	}
	for _, a := range start.Attr {
		if a.Name.Space == XMLSchemaInstanceNS && a.Name.Local == "type" {
			g.Type = a.Value
			g.Xmlns = XMLSchemaInstanceNS
		}
	}
	return nil
}
