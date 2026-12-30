//
// Copyright 2022 The GUAC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package spdx

import (
	"bytes"
	"fmt"

	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/spdx/tools-golang/json"
	"github.com/spdx/tools-golang/tagvalue"
)

// SPDXProcessor processes SPDX documents.
// Supports JSON and tag-value SPDX documents
type SPDXProcessor struct {
}

func (p *SPDXProcessor) ValidateSchema(d *processor.Document) error {
	if d.Type != processor.DocumentSPDX {
		return fmt.Errorf("expected document type: %v, actual document type: %v", processor.DocumentSPDX, d.Type)
	}

	switch d.Format {
	case processor.FormatJSON:
		doc, err := json.Read(bytes.NewReader(d.Blob))
		if err != nil {
			return err
		}
		if doc.SPDXIdentifier != "DOCUMENT" {
			return fmt.Errorf("document SPDXIdentifier should be DOCUMENT")
		}
		return nil
	}

	// tag-value documents are guessed as unknown, or as XML when they contain <text> blocks
	doc, err := tagvalue.Read(bytes.NewReader(d.Blob))
	if err != nil {
		return fmt.Errorf("unable to support parsing of SPDX document format: %v", d.Format)
	}
	if doc.SPDXIdentifier != "DOCUMENT" {
		return fmt.Errorf("document SPDXIdentifier should be DOCUMENT")
	}
	return nil
}

// Unpack takes in the document and tries to unpack it
// if there is a valid decomposition of sub-documents.
//
// Returns empty list and nil error if nothing to unpack
// Returns unpacked list and nil error if successfully unpacked
func (p *SPDXProcessor) Unpack(d *processor.Document) ([]*processor.Document, error) {
	if d.Type != processor.DocumentSPDX {
		return nil, fmt.Errorf("expected document type: %v, actual document type: %v", processor.DocumentSPDX, d.Type)
	}

	// SPDX doesn't unpack into additional documents at the moment.
	return []*processor.Document{}, nil
}
