//
// Copyright 2026 The GUAC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package spdx

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/logging"
)

func isDepTargets(t *testing.T, blob string) []string {
	t.Helper()
	ctx := logging.WithLogger(context.Background())
	s := NewSpdxParser()
	doc := &processor.Document{
		Blob:   []byte(blob),
		Format: processor.FormatJSON,
		Type:   processor.DocumentSPDX,
	}
	if err := s.Parse(ctx, doc); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	var got []string
	for _, d := range s.GetPredicates(ctx).IsDependency {
		got = append(got, d.Pkg.Name+" -> "+d.DepPkg.Name)
	}
	sort.Strings(got)
	return got
}

// A dependency target with several purls is several GUAC packages; every one
// of them must get a dependency edge, not only the first (#3380).
func TestSPDXDependencyOnElementWithMultiplePurls(t *testing.T) {
	got := isDepTargets(t, `{
	"spdxVersion": "SPDX-2.3",
	"SPDXID": "SPDXRef-DOCUMENT",
	"name": "multi-purl",
	"creationInfo": { "created": "2023-01-01T01:01:01.00Z" },
	"packages": [
		{ "SPDXID": "SPDXRef-A", "name": "a", "versionInfo": "1.0",
		  "externalRefs": [{ "referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/a@1.0" }] },
		{ "SPDXID": "SPDXRef-B", "name": "dep", "versionInfo": "2.0",
		  "externalRefs": [
			{ "referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/dep@2.0?repository_id=repo-a" },
			{ "referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/dep@2.0?repository_id=repo-b" }] }
	],
	"relationships": [
		{ "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-A" },
		{ "spdxElementId": "SPDXRef-A", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-B" }
	]
}`)
	want := []string{"a -> dep", "a -> dep"}
	if !slices.Equal(got, want) {
		t.Errorf("IsDependency edges = %v, want %v (one per purl of dep)", got, want)
	}
}
