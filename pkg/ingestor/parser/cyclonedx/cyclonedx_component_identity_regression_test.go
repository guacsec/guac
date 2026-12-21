//
// Copyright 2026 The GUAC Authors.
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

package cyclonedx

import (
	"context"
	"fmt"
	"testing"

	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/logging"
)

func TestMissingBOMRefNoCrossProduct(t *testing.T) {
	blob := `{
 "bomFormat":"CycloneDX","specVersion":"1.5","version":1,
 "metadata":{"timestamp":"2024-01-01T00:00:00Z","component":{
   "type":"application","name":"root","version":"1.0","purl":"pkg:npm/root@1.0",
   "licenses":[{"license":{"id":"MIT"}}],
   "hashes":[{"alg":"SHA-256","content":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},
 "components":[
   {"type":"library","name":"child-a","version":"2.0","purl":"pkg:npm/child-a@2.0",
    "licenses":[{"license":{"id":"Apache-2.0"}}],
    "hashes":[{"alg":"SHA-256","content":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
   {"type":"library","name":"child-b","version":"3.0","purl":"pkg:npm/child-b@3.0",
    "licenses":[{"license":{"id":"GPL-3.0-only"}}],
    "hashes":[{"alg":"SHA-256","content":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]}
 ]
}`
	p := NewCycloneDXParser()
	doc := &processor.Document{Blob: []byte(blob), Format: processor.FormatJSON, Type: processor.DocumentCycloneDX}
	ctx := logging.WithLogger(context.Background())
	if err := p.Parse(ctx, doc); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	preds := p.GetPredicates(ctx)
	if len(preds.HasSBOM) != 1 || preds.HasSBOM[0].Artifact == nil || preds.HasSBOM[0].Artifact.Digest != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("expected single HasSBOM on root artifact, got %+v", preds.HasSBOM)
	}
	gotOcc := map[string]string{}
	for _, occ := range preds.IsOccurrence {
		gotOcc[occ.Pkg.Name] = occ.Artifact.Digest
	}
	wantOcc := map[string]string{
		"root":    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"child-a": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"child-b": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
	}
	if len(preds.IsOccurrence) != 3 {
		t.Errorf("expected 3 IsOccurrence predicates, got %d: %v", len(preds.IsOccurrence), gotOcc)
	}
	for pkg, digest := range wantOcc {
		if gotOcc[pkg] != digest {
			t.Errorf("occurrence for %s = %q, want %q", pkg, gotOcc[pkg], digest)
		}
	}
	gotLegal := map[string]string{}
	for _, legal := range preds.CertifyLegal {
		gotLegal[legal.Pkg.Name] = legal.CertifyLegal.DeclaredLicense
	}
	wantLegal := map[string]string{"root": "MIT", "child-a": "Apache-2.0", "child-b": "GPL-3.0-only"}
	if len(preds.CertifyLegal) != 3 {
		t.Errorf("expected 3 CertifyLegal predicates, got %d: %v", len(preds.CertifyLegal), gotLegal)
	}
	for pkg, license := range wantLegal {
		if gotLegal[pkg] != license {
			t.Errorf("legal for %s = %q, want %q", pkg, gotLegal[pkg], license)
		}
	}
}

func TestExplicitBOMRefDoesNotCollideWithAnonymousIdentity(t *testing.T) {
	// The explicit bom-ref in this synthetic document uses the same literal
	// string that an earlier proposal used for generated keys. Internal
	// identities must remain separate even when an explicit reference has
	// that exact value.
	blob := `{
 "bomFormat":"CycloneDX","specVersion":"1.5","version":1,
 "metadata":{"timestamp":"2024-01-01T00:00:00Z","component":{
   "type":"application","bom-ref":"root","name":"root","version":"1.0","purl":"pkg:npm/root@1.0",
   "licenses":[{"license":{"id":"MIT"}}],
   "hashes":[{"alg":"SHA-256","content":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}},
 "components":[
   {"type":"library","bom-ref":"\u0000guac-anonymous-ref-0","name":"explicit","version":"2.0","purl":"pkg:npm/explicit@2.0",
    "licenses":[{"license":{"id":"Apache-2.0"}}],
    "hashes":[{"alg":"SHA-256","content":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]},
   {"type":"library","name":"anonymous","version":"3.0","purl":"pkg:npm/anonymous@3.0",
    "licenses":[{"license":{"id":"GPL-3.0-only"}}],
    "hashes":[{"alg":"SHA-256","content":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]}
 ],
 "dependencies":[
   {"ref":"root","dependsOn":["\u0000guac-anonymous-ref-0"]}
 ]
}`
	p := NewCycloneDXParser()
	doc := &processor.Document{Blob: []byte(blob), Format: processor.FormatJSON, Type: processor.DocumentCycloneDX}
	ctx := logging.WithLogger(context.Background())
	if err := p.Parse(ctx, doc); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	preds := p.GetPredicates(ctx)
	if len(preds.HasSBOM) != 1 || preds.HasSBOM[0].Artifact == nil || preds.HasSBOM[0].Artifact.Digest != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("expected single HasSBOM on root artifact, got %+v", preds.HasSBOM)
	}
	gotOcc := map[string]string{}
	for _, occ := range preds.IsOccurrence {
		gotOcc[occ.Pkg.Name] = occ.Artifact.Digest
	}
	wantOcc := map[string]string{
		"root":      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"explicit":  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"anonymous": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
	}
	if len(preds.IsOccurrence) != 3 {
		t.Errorf("expected 3 IsOccurrence predicates, got %d: %v", len(preds.IsOccurrence), gotOcc)
	}
	for pkg, digest := range wantOcc {
		if gotOcc[pkg] != digest {
			t.Errorf("occurrence for %s = %q, want %q", pkg, gotOcc[pkg], digest)
		}
	}
	gotLegal := map[string]string{}
	for _, legal := range preds.CertifyLegal {
		gotLegal[legal.Pkg.Name] = legal.CertifyLegal.DeclaredLicense
	}
	wantLegal := map[string]string{"root": "MIT", "explicit": "Apache-2.0", "anonymous": "GPL-3.0-only"}
	if len(preds.CertifyLegal) != 3 {
		t.Errorf("expected 3 CertifyLegal predicates, got %d: %v", len(preds.CertifyLegal), gotLegal)
	}
	for pkg, license := range wantLegal {
		if gotLegal[pkg] != license {
			t.Errorf("legal for %s = %q, want %q", pkg, gotLegal[pkg], license)
		}
	}
	gotEdges := map[string]bool{}
	for _, dep := range preds.IsDependency {
		gotEdges[fmt.Sprintf("%s -> %s (%s)", dep.Pkg.Name, dep.DepPkg.Name, dep.IsDependency.DependencyType)] = true
	}
	if !gotEdges["root -> explicit (DIRECT)"] {
		t.Errorf("expected explicit dependency edge root -> explicit (DIRECT), got %v", gotEdges)
	}
}
