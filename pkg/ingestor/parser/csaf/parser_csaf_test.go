//
// Copyright 2023 The GUAC Authors.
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

package csaf

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/guacsec/guac/pkg/ingestor/parser/common"

	"github.com/openvex/go-vex/pkg/csaf"

	"github.com/google/go-cmp/cmp"
	"github.com/guacsec/guac/internal/testing/testdata"
	"github.com/guacsec/guac/pkg/assembler"
	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/logging"
)

func Test_csafParser(t *testing.T) {
	ctx := logging.WithLogger(context.Background())
	tests := []struct {
		name           string
		doc            *processor.Document
		wantPredicates *assembler.IngestPredicates
		wantErr        bool
	}{{
		name: "valid big CSAF document",
		doc: &processor.Document{
			Blob:   testdata.CsafExampleRedHat,
			Format: processor.FormatJSON,
			Type:   processor.DocumentCsaf,
			SourceInformation: processor.SourceInformation{
				Collector: "TestCollector",
				Source:    "TestSource",
			},
		},
		wantPredicates: &assembler.IngestPredicates{
			Vex:         testdata.CsafVexIngest,
			CertifyVuln: testdata.CsafCertifyVulnIngest,
		},
		wantErr: false,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewCsafParser()
			err := s.Parse(ctx, tt.doc)
			if (err != nil) != tt.wantErr {
				t.Errorf("csafParse.Parse() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err != nil {
				return
			}

			preds := s.GetPredicates(ctx)
			if d := cmp.Diff(tt.wantPredicates, preds, testdata.IngestPredicatesCmpOpts...); len(d) != 0 {
				t.Errorf("csaf.GetPredicate mismatch values (+got, -expected): %s", d)
			}
		})
	}
}

func Test_csafParser_recommended(t *testing.T) {
	ctx := logging.WithLogger(context.Background())
	purls := map[string]string{
		"fixed-ref": "pkg:rpm/suse/perl-base@5.26.1-150300.17.26.1",
		"still-ref": "pkg:rpm/suse/perl@5.26.1-150300.17.26.1",
	}
	tree := csaf.ProductBranch{
		Relationships: []csaf.Relationship{
			{FullProductName: csaf.Product{ID: "SLES:perl-base"}, ProductRef: "fixed-ref"},
			{FullProductName: csaf.Product{ID: "SLES:perl"}, ProductRef: "still-ref"},
		},
	}
	for ref, purl := range purls {
		tree.Branches = append(tree.Branches, csaf.ProductBranch{
			Name:    ref,
			Product: csaf.Product{ID: ref, IdentificationHelper: map[string]string{"purl": purl}},
		})
	}
	c := &csafParser{identifierStrings: &common.IdentifierStrings{}, csaf: &csaf.CSAF{
		ProductTree: tree,
		Vulnerabilities: []csaf.Vulnerability{{
			CVE: "CVE-2026-19487",
			ProductStatus: map[string][]string{
				"recommended":    {"SLES:perl-base", "SLES:perl"},
				"known_affected": {"SLES:perl"},
			},
		}},
	}}

	preds := c.GetPredicates(ctx)

	got := map[string]generated.VexStatus{}
	for _, v := range preds.Vex {
		got[v.Pkg.Name] = v.VexData.Status
	}
	want := map[string]generated.VexStatus{
		"perl-base": generated.VexStatusFixed,
		"perl":      generated.VexStatusAffected,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("unexpected VEX statuses (-want +got): %s", d)
	}

	noVuln := map[string]bool{}
	for _, cv := range preds.CertifyVuln {
		noVuln[cv.Pkg.Name] = cv.Vulnerability.Type == "NoVuln"
	}
	if d := cmp.Diff(map[string]bool{"perl-base": true, "perl": false}, noVuln); d != "" {
		t.Errorf("unexpected CertifyVuln nodes (-want +got): %s", d)
	}
}

func Test_resolvePurl(t *testing.T) {
	// Branch name differs from product_id, plus nested and top-level relationships.
	defaultTestTree := csaf.ProductBranch{
		Name: "node1",
		Branches: []csaf.ProductBranch{
			{
				Name: "2.17.0",
				Product: csaf.Product{
					ID: "CSAFPID-0001",
					IdentificationHelper: map[string]string{
						"purl": "test 2",
					},
				},
				Relationships: []csaf.Relationship{
					{
						FullProductName: csaf.Product{
							ID: "relationshipProductID2",
						},
						ProductRef: "CSAFPID-0001",
					},
				},
			},
		},
		Relationships: []csaf.Relationship{
			{
				FullProductName: csaf.Product{
					ID: "REL-0001",
					IdentificationHelper: map[string]string{
						"purl": "rel purl",
					},
				},
				ProductRef: "CSAFPID-0001",
			},
		},
	}

	defaultReturnedPurl := defaultTestTree.Branches[0].Product.IdentificationHelper["purl"]
	relReturnedPurl := defaultTestTree.Relationships[0].FullProductName.IdentificationHelper["purl"]

	// Distinct subtrees sharing identical branch names should not collide in visited tracking.
	duplicateNamesTree := csaf.ProductBranch{
		Name: "root",
		Branches: []csaf.ProductBranch{
			{
				Name: "vendor-a",
				Branches: []csaf.ProductBranch{
					{
						Name: "v1",
						Branches: []csaf.ProductBranch{
							{
								Name: "linux",
								Product: csaf.Product{
									ID:                   "PID-A",
									IdentificationHelper: map[string]string{"purl": "purl-a"},
								},
							},
						},
					},
				},
			},
			{
				Name: "vendor-b",
				Branches: []csaf.ProductBranch{
					{
						Name: "v1",
						Branches: []csaf.ProductBranch{
							{
								Name: "linux",
								Product: csaf.Product{
									ID:                   "PID-B",
									IdentificationHelper: map[string]string{"purl": "purl-b"},
								},
							},
						},
					},
				},
			},
		},
	}
	duplicateBranchPurl := "purl-b"

	// Branches sharing a backing array with different slice lengths should visit all elements.
	sharedBranches := []csaf.ProductBranch{
		{
			Name: "first",
			Product: csaf.Product{
				ID:                   "SHARED-1",
				IdentificationHelper: map[string]string{"purl": "purl-shared-1"},
			},
		},
		{
			Name: "second",
			Product: csaf.Product{
				ID:                   "SHARED-2",
				IdentificationHelper: map[string]string{"purl": "purl-shared-2"},
			},
		},
	}
	sharedSliceTree := csaf.ProductBranch{
		Name: "root",
		Branches: []csaf.ProductBranch{
			{Name: "short", Branches: sharedBranches[:1]},
			{Name: "full", Branches: sharedBranches[:2]},
		},
	}
	sharedSecondPurl := "purl-shared-2"

	// Cyclic branch tree to verify stack-overflow protection.
	stackOverflowTree := csaf.ProductBranch{
		Name: "node1",
		Product: csaf.Product{
			Name: "productName1",
			ID:   "productID1",
		},
		Category: "category1",
		Branches: []csaf.ProductBranch{
			{
				Name: "node2",
				Product: csaf.Product{
					Name: "productName2",
					ID:   "productID2",
				},
				Category: "category2",
			},
		},
	}
	stackOverflowTree.Branches[0].Branches = append(stackOverflowTree.Branches[0].Branches, stackOverflowTree)

	tests := []struct {
		name      string
		tree      csaf.ProductBranch
		productID string
		want      *string
	}{
		{
			name:      "branch product matched by product_id not branch name",
			tree:      defaultTestTree,
			productID: "CSAFPID-0001",
			want:      &defaultReturnedPurl,
		},
		{
			name:      "branch name alone does not match",
			tree:      defaultTestTree,
			productID: "2.17.0",
			want:      nil,
		},
		{
			name:      "nested relationship resolves to branch product_id",
			tree:      defaultTestTree,
			productID: "relationshipProductID2",
			want:      &defaultReturnedPurl,
		},
		{
			name:      "relationship full_product_name purl",
			tree:      defaultTestTree,
			productID: "REL-0001",
			want:      &relReturnedPurl,
		},
		{
			name:      "empty product_id returns nil",
			tree:      defaultTestTree,
			productID: "",
			want:      nil,
		},
		{
			name:      "identical branch names in distinct subtrees",
			tree:      duplicateNamesTree,
			productID: "PID-B",
			want:      &duplicateBranchPurl,
		},
		{
			name:      "shared backing array subslices with different lengths",
			tree:      sharedSliceTree,
			productID: "SHARED-2",
			want:      &sharedSecondPurl,
		},
		{
			name:      "cyclic tree does not stack overflow",
			tree:      stackOverflowTree,
			productID: "not equal to any tree nodes",
			want:      nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := &csafParser{
				identifierStrings: &common.IdentifierStrings{},
				csaf:              &csaf.CSAF{ProductTree: test.tree},
			}
			if got := p.resolvePurl(test.productID); !reflect.DeepEqual(got, test.want) {
				t.Errorf("resolvePurl() = %v, want %v", got, test.want)
			}
		})
	}
}

func Test_csafParser_productLookup(t *testing.T) {
	ctx := logging.WithLogger(context.Background())

	tests := []struct {
		name      string
		blob      string
		wantVex   map[string]generated.VexStatus
		wantPurls []string
	}{
		{
			name: "products in branches without relationships",
			blob: `{
				"document": {
					"tracking": {
						"id": "Kunbus-2026-0000009",
						"current_release_date": "2026-08-12T07:05:11Z"
					}
				},
				"product_tree": {
					"branches": [{
						"category": "vendor",
						"name": "KUNBUS",
						"branches": [{
							"category": "product_name",
							"name": "Pictory",
							"branches": [
								{
									"category": "product_version",
									"name": "2.17.0",
									"product": {
										"name": "KUNBUS Pictory 2.17.0",
										"product_id": "CSAFPID-0001",
										"product_identification_helper": {
											"purl": "pkg:deb/debian/pictory@2.17.0-1%2Bdeb13%2B1"
										}
									}
								},
								{
									"category": "product_version_range",
									"name": "vers:deb/<=2.16.0",
									"product": {
										"name": "KUNBUS Pictory vers:deb/<=2.16.0",
										"product_id": "CSAFPID-0002",
										"product_identification_helper": {
											"purl": "pkg:deb/debian/pictory@%3C%3D2.16.0"
										}
									}
								}
							]
						}]
					}]
				},
				"vulnerabilities": [{
					"cve": "CVE-2026-57469",
					"product_status": {
						"fixed": ["CSAFPID-0001"],
						"known_affected": ["CSAFPID-0002"]
					}
				}]
			}`,
			wantVex: map[string]generated.VexStatus{
				"pictory@2.17.0-1+deb13+1": generated.VexStatusFixed,
				"pictory@<=2.16.0":         generated.VexStatusAffected,
			},
			wantPurls: []string{
				"pkg:deb/debian/pictory@2.17.0-1%2Bdeb13%2B1",
				"pkg:deb/debian/pictory@%3C%3D2.16.0",
			},
		},
		{
			name: "products in full_product_names without relationships including non-string helper fields",
			blob: `{
				"document": {
					"tracking": {
						"id": "ADV-FPN-1",
						"current_release_date": "2026-08-12T07:05:11Z"
					}
				},
				"product_tree": {
					"full_product_names": [
						{
							"name": "Widget 1.2.3",
							"product_id": "FPN-0001",
							"product_identification_helper": {
								"purl": "pkg:generic/widget@1.2.3",
								"hashes": [{"file_hashes": [{"algorithm": "sha256", "value": "deadbeef"}]}],
								"model_numbers": ["W-100"],
								"skus": ["SKU-1"]
							}
						},
						{
							"name": "Widget 1.2.2",
							"product_id": "FPN-0002",
							"product_identification_helper": {
								"purl": "pkg:generic/widget@1.2.2",
								"sbom_urls": ["https://example.com/sbom.json"]
							}
						},
						{
							"name": "Hardware Only",
							"product_id": "FPN-NO-PURL",
							"product_identification_helper": {
								"serial_numbers": ["SN-1"]
							}
						}
					]
				},
				"vulnerabilities": [{
					"cve": "CVE-2026-00001",
					"product_status": {
						"fixed": ["FPN-0001"],
						"known_not_affected": ["FPN-0002"]
					}
				}]
			}`,
			wantVex: map[string]generated.VexStatus{
				"widget@1.2.3": generated.VexStatusFixed,
				"widget@1.2.2": generated.VexStatusNotAffected,
			},
			wantPurls: []string{
				"pkg:generic/widget@1.2.3",
				"pkg:generic/widget@1.2.2",
			},
		},
		{
			name: "relationship direct purl, branch product_id mismatch, full_product_names ref, and chained relationship",
			blob: `{
				"document": {
					"tracking": {
						"id": "ADV-REL-1",
						"current_release_date": "2026-08-12T07:05:11Z"
					}
				},
				"product_tree": {
					"branches": [{
						"category": "product_version",
						"name": "1.0.0",
						"product": {
							"name": "Branch Pkg 1.0.0",
							"product_id": "BRANCH-PID",
							"product_identification_helper": {
								"purl": "pkg:generic/branchpkg@1.0.0"
							}
						}
					}],
					"full_product_names": [{
						"name": "FPN Pkg 2.0.0",
						"product_id": "FPN-PID",
						"product_identification_helper": {
							"purl": "pkg:generic/fpnpkg@2.0.0"
						}
					}],
					"relationships": [
						{
							"category": "default_component_of",
							"full_product_name": {
								"name": "Direct Rel Pkg 3.0.0",
								"product_id": "REL-DIRECT",
								"product_identification_helper": {
									"purl": "pkg:generic/directrel@3.0.0"
								}
							},
							"product_reference": "UNRESOLVED",
							"relates_to_product_reference": "PLATFORM"
						},
						{
							"category": "default_component_of",
							"full_product_name": {
								"name": "Branch Rel",
								"product_id": "REL-BRANCH"
							},
							"product_reference": "BRANCH-PID",
							"relates_to_product_reference": "PLATFORM"
						},
						{
							"category": "default_component_of",
							"full_product_name": {
								"name": "FPN Rel",
								"product_id": "REL-FPN"
							},
							"product_reference": "FPN-PID",
							"relates_to_product_reference": "PLATFORM"
						},
						{
							"category": "default_component_of",
							"full_product_name": {
								"name": "Chained Rel",
								"product_id": "REL-CHAINED"
							},
							"product_reference": "REL-FPN",
							"relates_to_product_reference": "PLATFORM"
						}
					]
				},
				"vulnerabilities": [{
					"cve": "CVE-2026-00002",
					"product_status": {
						"fixed": ["REL-DIRECT", "REL-BRANCH"],
						"known_affected": ["REL-CHAINED"]
					}
				}]
			}`,
			wantVex: map[string]generated.VexStatus{
				"directrel@3.0.0": generated.VexStatusFixed,
				"branchpkg@1.0.0": generated.VexStatusFixed,
				"fpnpkg@2.0.0":    generated.VexStatusAffected,
			},
			wantPurls: []string{
				"pkg:generic/directrel@3.0.0",
				"pkg:generic/branchpkg@1.0.0",
				"pkg:generic/fpnpkg@2.0.0",
			},
		},
		{
			name: "cyclic relationships and empty product_id terminate cleanly",
			blob: `{
				"document": {
					"tracking": {
						"id": "ADV-CYCLE-1",
						"current_release_date": "2026-08-12T07:05:11Z"
					}
				},
				"product_tree": {
					"relationships": [
						{
							"category": "default_component_of",
							"full_product_name": {"name": "A", "product_id": "CYCLE-A"},
							"product_reference": "CYCLE-B",
							"relates_to_product_reference": "PLATFORM"
						},
						{
							"category": "default_component_of",
							"full_product_name": {"name": "B", "product_id": "CYCLE-B"},
							"product_reference": "CYCLE-A",
							"relates_to_product_reference": "PLATFORM"
						}
					]
				},
				"vulnerabilities": [{
					"cve": "CVE-2026-00003",
					"product_status": {
						"fixed": ["CYCLE-A", ""]
					}
				}]
			}`,
			wantVex:   map[string]generated.VexStatus{},
			wantPurls: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewCsafParser()
			err := p.Parse(ctx, &processor.Document{
				Blob:   []byte(tt.blob),
				Format: processor.FormatJSON,
				Type:   processor.DocumentCsaf,
			})
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}

			preds := p.GetPredicates(ctx)
			gotVex := map[string]generated.VexStatus{}
			for _, v := range preds.Vex {
				gotVex[v.Pkg.Name+"@"+*v.Pkg.Version] = v.VexData.Status
			}
			if d := cmp.Diff(tt.wantVex, gotVex); d != "" {
				t.Errorf("unexpected VEX statements (-want +got): %s", d)
			}

			ids, err := p.GetIdentifiers(ctx)
			if err != nil {
				t.Fatalf("GetIdentifiers() error = %v", err)
			}
			if d := cmp.Diff(tt.wantPurls, ids.PurlStrings); d != "" {
				t.Errorf("unexpected identifier purls (-want +got): %s", d)
			}
		})
	}
}

func Test_csafParser_reusedClearsFullProductNames(t *testing.T) {
	ctx := logging.WithLogger(context.Background())
	p := NewCsafParser()

	firstDoc := `{
		"document": {"tracking": {"id": "DOC-1", "current_release_date": "2026-08-12T07:05:11Z"}},
		"product_tree": {
			"full_product_names": [{
				"name": "Old 1.0",
				"product_id": "PID-1",
				"product_identification_helper": {"purl": "pkg:generic/old@1.0"}
			}]
		},
		"vulnerabilities": [{"cve": "CVE-2026-00010", "product_status": {"fixed": ["PID-1"]}}]
	}`
	if err := p.Parse(ctx, &processor.Document{Blob: []byte(firstDoc), Format: processor.FormatJSON, Type: processor.DocumentCsaf}); err != nil {
		t.Fatalf("first Parse() error = %v", err)
	}
	if preds := p.GetPredicates(ctx); len(preds.Vex) != 1 {
		t.Fatalf("first GetPredicates() returned %d VEX statements, want 1", len(preds.Vex))
	}

	secondDoc := `{
		"document": {"tracking": {"id": "DOC-2", "current_release_date": "2026-08-12T07:05:11Z"}},
		"product_tree": {},
		"vulnerabilities": [{"cve": "CVE-2026-00011", "product_status": {"fixed": ["PID-1"]}}]
	}`
	if err := p.Parse(ctx, &processor.Document{Blob: []byte(secondDoc), Format: processor.FormatJSON, Type: processor.DocumentCsaf}); err != nil {
		t.Fatalf("second Parse() error = %v", err)
	}
	if preds := p.GetPredicates(ctx); len(preds.Vex) != 0 {
		t.Errorf("second GetPredicates() returned %d VEX statements, want 0 (stale full_product_names leaked)", len(preds.Vex))
	}
}

func Test_csafParser_deepRelationshipChainLinearTime(t *testing.T) {
	ctx := logging.WithLogger(context.Background())

	const chainLen = 2000
	rels := make([]csaf.Relationship, 0, chainLen+chainLen)
	fixedIDs := make([]string, 0, chainLen)
	for i := 0; i < chainLen; i++ {
		next := fmt.Sprintf("REL-%d", i+1)
		if i == chainLen-1 {
			next = "LEAF-PID"
		}
		id := fmt.Sprintf("REL-%d", i)
		rels = append(rels, csaf.Relationship{
			FullProductName: csaf.Product{ID: id},
			ProductRef:      next,
		})
		fixedIDs = append(fixedIDs, id)
	}
	// Also include an unresolved chain queried repeatedly to exercise negative memoization.
	for i := 0; i < chainLen; i++ {
		rels = append(rels, csaf.Relationship{
			FullProductName: csaf.Product{ID: fmt.Sprintf("DEAD-%d", i)},
			ProductRef:      fmt.Sprintf("DEAD-%d", i+1),
		})
	}
	notAffectedIDs := make([]string, chainLen)
	for i := range notAffectedIDs {
		notAffectedIDs[i] = "DEAD-0"
	}

	c := &csafParser{
		identifierStrings: &common.IdentifierStrings{},
		csaf: &csaf.CSAF{
			ProductTree: csaf.ProductBranch{
				Branches: []csaf.ProductBranch{
					{
						Name: "1.0.0",
						Product: csaf.Product{
							ID:                   "LEAF-PID",
							IdentificationHelper: map[string]string{"purl": "pkg:generic/chainpkg@1.0.0"},
						},
					},
				},
				Relationships: rels,
			},
			Vulnerabilities: []csaf.Vulnerability{{
				CVE: "CVE-2026-00099",
				ProductStatus: map[string][]string{
					"fixed":              fixedIDs,
					"known_not_affected": notAffectedIDs,
				},
			}},
		},
	}

	preds := c.GetPredicates(ctx)
	if len(preds.Vex) != chainLen {
		t.Fatalf("GetPredicates() returned %d VEX statements, want %d", len(preds.Vex), chainLen)
	}
}

func Test_csafParser_GetIdentifiers(t *testing.T) {
	type fields struct {
		doc               *processor.Document
		identifierStrings *common.IdentifierStrings
	}
	test := struct {
		name    string
		fields  fields
		ctx     context.Context
		want    *common.IdentifierStrings
		wantErr bool
	}{
		name: "default test",
		fields: fields{
			doc: &processor.Document{
				Blob:   testdata.CsafExampleRedHat,
				Format: processor.FormatJSON,
				Type:   processor.DocumentCsaf,
				SourceInformation: processor.SourceInformation{
					Collector: "TestCollector",
					Source:    "TestSource",
				},
			},
			identifierStrings: &common.IdentifierStrings{},
		},
		ctx: context.Background(),
		want: &common.IdentifierStrings{
			PurlStrings: []string{
				"pkg:rpm/redhat/openssl@1.1.1k-8.el8_6?arch=aarch64&epoch=1",
				"pkg:rpm/redhat/nginx@1.20.1-1.module%2Bel8.8.0%2B20359%2B9bd89172.1?arch=x86_64&epoch=1",
				"pkg:rpm/redhat/openssl@1.1.1k-7.el8_6?arch=x86_64&epoch=1",
			},
		},
	}

	c := NewCsafParser()

	err := c.Parse(test.ctx, test.fields.doc)
	if err != nil {
		t.Errorf("Parse() error = %v", err)
		return
	}

	_ = c.GetPredicates(test.ctx)

	got, err := c.GetIdentifiers(test.ctx)
	if (err != nil) != test.wantErr {
		t.Errorf("GetIdentifiers() error = %v, wantErr %v", err, test.wantErr)
		return
	}
	if d := cmp.Diff(test.want, got, testdata.IngestPredicatesCmpOpts...); len(d) != 0 {
		t.Errorf("csaf.GetPredicate mismatch values (+got, -expected): %s", d)
	}
}
