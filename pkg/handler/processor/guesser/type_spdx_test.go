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

package guesser

import (
	"testing"

	"github.com/guacsec/guac/internal/testing/testdata"
	"github.com/guacsec/guac/pkg/handler/processor"
)

func Test_spdxTypeGuesser_GuessDocumentType(t *testing.T) {
	testCases := []struct {
		name     string
		blob     []byte
		format   processor.FormatType
		expected processor.DocumentType
	}{{
		name: "invalid spdx Document",
		blob: []byte(`{
			"abc": "def"
		}`),
		expected: processor.DocumentUnknown,
	}, {
		name:     "invalid spdx Document",
		blob:     testdata.SpdxInvalidExample,
		expected: processor.DocumentUnknown,
	}, {
		name:     "valid small spdx Document",
		blob:     testdata.SpdxExampleSmall,
		expected: processor.DocumentSPDX,
	}, {
		name:     "valid big spdx Document",
		blob:     testdata.SpdxExampleBig,
		expected: processor.DocumentSPDX,
	}, {
		name:     "valid tag-value spdx Document with unknown format",
		blob:     testdata.SpdxZephyrTagValue,
		format:   processor.FormatUnknown,
		expected: processor.DocumentSPDX,
	}, {
		name:     "valid tag-value spdx Document guessed as XML",
		blob:     testdata.SpdxZephyrTagValue,
		format:   processor.FormatXML,
		expected: processor.DocumentSPDX,
	}, {
		name:     "invalid tag-value spdx Document",
		blob:     []byte("abc: def\n"),
		format:   processor.FormatUnknown,
		expected: processor.DocumentUnknown,
	}}
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			format := tt.format
			if format == "" {
				format = processor.FormatJSON
			}
			guesser := &spdxTypeGuesser{}
			f := guesser.GuessDocumentType(tt.blob, format)
			if f != tt.expected {
				t.Errorf("got the wrong format, got %v, expected %v", f, tt.expected)
			}
		})
	}
}
