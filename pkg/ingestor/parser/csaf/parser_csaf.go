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
	"slices"

	jsoniter "github.com/json-iterator/go"

	"github.com/guacsec/guac/pkg/assembler"
	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	"github.com/guacsec/guac/pkg/assembler/helpers"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/ingestor/parser/common"
	"github.com/guacsec/guac/pkg/logging"

	"github.com/openvex/go-vex/pkg/csaf"
)

var (
	json              = jsoniter.ConfigCompatibleWithStandardLibrary
	justificationsMap = map[string]generated.VexJustification{
		"component_not_present":                             generated.VexJustificationComponentNotPresent,
		"vulnerable_code_not_present":                       generated.VexJustificationVulnerableCodeNotPresent,
		"vulnerable_code_not_in_execute_path":               generated.VexJustificationVulnerableCodeNotInExecutePath,
		"vulnerable_code_cannot_be_controlled_by_adversary": generated.VexJustificationVulnerableCodeCannotBeControlledByAdversary,
		"inline_mitigations_already_exist":                  generated.VexJustificationInlineMitigationsAlreadyExist,
	}

	vexStatusMap = map[string]generated.VexStatus{
		"known_not_affected":  generated.VexStatusNotAffected,
		"known_affected":      generated.VexStatusAffected,
		"fixed":               generated.VexStatusFixed,
		"first_fixed":         generated.VexStatusFixed,
		"under_investigation": generated.VexStatusUnderInvestigation,
		"first_affected":      generated.VexStatusAffected,
		"last_affected":       generated.VexStatusAffected,
		"recommended":         generated.VexStatusFixed, // versions with a fix, CSAF 2.0 section 3.2.3.9
	}
)

type csafFullProduct struct {
	ID                   string `json:"product_id"`
	IdentificationHelper struct {
		PURL string `json:"purl"`
	} `json:"product_identification_helper"`
}

// csafDocument extends csaf.CSAF to capture product_tree.full_product_names,
// which github.com/openvex/go-vex/pkg/csaf does not model on ProductBranch.
type csafDocument struct {
	csaf.CSAF
	ProductTree struct {
		csaf.ProductBranch
		FullProductNames []csafFullProduct `json:"full_product_names"`
	} `json:"product_tree"`
}

type csafProductIndex struct {
	purlByID       map[string]string
	productRefByID map[string]string
	resolvedPurl   map[string]string
}

type csafParser struct {
	doc               *processor.Document
	identifierStrings *common.IdentifierStrings

	csaf             *csaf.CSAF
	fullProductNames []csafFullProduct
	productIndex     *csafProductIndex
}

func NewCsafParser() common.DocumentParser {
	return &csafParser{
		identifierStrings: &common.IdentifierStrings{},
	}
}

// initializeCSAFParser clears out all values for the next iteration
func (c *csafParser) initializeCSAFParser() {
	c.doc = nil
	c.identifierStrings = &common.IdentifierStrings{}
	c.csaf = nil
	c.fullProductNames = nil
	c.productIndex = nil
}

// Parse breaks out the document into the graph components
func (c *csafParser) Parse(ctx context.Context, doc *processor.Document) error {
	c.initializeCSAFParser()
	c.doc = doc
	var parsed csafDocument
	err := json.Unmarshal(doc.Blob, &parsed)
	if err != nil {
		return fmt.Errorf("failed to parse CSAF: %w", err)
	}
	parsed.CSAF.ProductTree = parsed.ProductTree.ProductBranch
	c.csaf = &parsed.CSAF
	c.fullProductNames = parsed.ProductTree.FullProductNames

	return nil
}

// GetIdentities gets the identity node from the document if they exist
func (c *csafParser) GetIdentities(ctx context.Context) []common.TrustInformation {
	return nil
}

func (c *csafParser) GetIdentifiers(ctx context.Context) (*common.IdentifierStrings, error) {
	// filter our duplicate identifiers
	common.RemoveDuplicateIdentifiers(c.identifierStrings)
	return c.identifierStrings, nil
}

// indexProductBranch traverses the CSAF product tree once, recording product
// purls (from branches and relationship full_product_name entries) and
// relationship product_reference links keyed by product_id.
func indexProductBranch(tree *csaf.ProductBranch, idx *csafProductIndex, visited map[*csaf.ProductBranch]bool) {
	if tree.Product.ID != "" {
		if purl := tree.Product.IdentificationHelper["purl"]; purl != "" {
			if _, exists := idx.purlByID[tree.Product.ID]; !exists {
				idx.purlByID[tree.Product.ID] = purl
			}
		}
	}

	for _, r := range tree.Relationships {
		if r.FullProductName.ID == "" {
			continue
		}
		if purl := r.FullProductName.IdentificationHelper["purl"]; purl != "" {
			if _, exists := idx.purlByID[r.FullProductName.ID]; !exists {
				idx.purlByID[r.FullProductName.ID] = purl
			}
		}
		if r.ProductRef != "" {
			if _, exists := idx.productRefByID[r.FullProductName.ID]; !exists {
				idx.productRefByID[r.FullProductName.ID] = r.ProductRef
			}
		}
	}

	for i := range tree.Branches {
		child := &tree.Branches[i]
		if visited[child] {
			continue
		}
		visited[child] = true
		indexProductBranch(child, idx, visited)
	}
}

func (c *csafParser) ensureProductIndex() *csafProductIndex {
	if c.productIndex != nil {
		return c.productIndex
	}

	idx := &csafProductIndex{
		purlByID:       make(map[string]string),
		productRefByID: make(map[string]string),
		resolvedPurl:   make(map[string]string),
	}
	for _, p := range c.fullProductNames {
		if p.ID != "" && p.IdentificationHelper.PURL != "" {
			if _, exists := idx.purlByID[p.ID]; !exists {
				idx.purlByID[p.ID] = p.IdentificationHelper.PURL
			}
		}
	}
	if c.csaf != nil {
		indexProductBranch(&c.csaf.ProductTree, idx, make(map[*csaf.ProductBranch]bool))
	}
	c.productIndex = idx
	return idx
}

// resolvePurl resolves the purl for productID across full_product_names,
// branches, and relationships, following product_reference chains when a
// relationship's full_product_name does not carry a purl directly.
func (c *csafParser) resolvePurl(productID string) *string {
	if productID == "" {
		return nil
	}
	idx := c.ensureProductIndex()

	if purl, ok := idx.purlByID[productID]; ok {
		return &purl
	}
	if purl, ok := idx.resolvedPurl[productID]; ok {
		if purl == "" {
			return nil
		}
		return &purl
	}

	seen := make(map[string]bool)
	var path []string
	cur := productID
	resolved := ""

	for cur != "" && !seen[cur] {
		if purl, ok := idx.purlByID[cur]; ok {
			resolved = purl
			break
		}
		if purl, ok := idx.resolvedPurl[cur]; ok {
			resolved = purl
			break
		}
		next, ok := idx.productRefByID[cur]
		if !ok {
			break
		}
		seen[cur] = true
		path = append(path, cur)
		cur = next
	}

	for _, id := range path {
		idx.resolvedPurl[id] = resolved
	}
	if resolved == "" {
		return nil
	}
	return &resolved
}

// findActionStatement searches the given Vulnerability tree to find the action statement
// for the product with the given product_id. If a matching product is found, it returns
// a pointer to the Details string for the Remediation.
// If no matching product is found, it returns nil.
func findActionStatement(tree *csaf.Vulnerability, product_id string) *string {
	for _, r := range tree.Remediations {
		for _, p := range r.ProductIDs {
			if p == product_id {
				return &r.Details
			}
		}
	}
	return nil
}

// findImpactStatement searches the given Vulnerability tree to find the impact statement
// for the product with the given product_id. If a matching product is found, it returns
// a pointer to the Details string for the Threat.
// If no matching product is found, it returns nil.
func findImpactStatement(tree *csaf.Vulnerability, product_id string) *string {
	for _, t := range tree.Threats {
		if t.Category == "impact" {
			for _, p := range t.ProductIDs {
				if p == product_id {
					return &t.Details
				}
			}
		}
	}
	return nil
}

// findPkgSpec finds the package specification for the product with the
// given ID in the CSAF document. It returns a pointer to the package
// specification and the purl it was built from if found, otherwise an error.
func (c *csafParser) findPkgSpec(ctx context.Context, product_id string) (*generated.PkgInputSpec, string, error) {
	purl := c.resolvePurl(product_id)
	if purl == nil {
		return nil, "", fmt.Errorf("unable to locate product url for id %s", product_id)
	}

	pkg, err := helpers.PurlToPkg(*purl)
	return pkg, *purl, err
}

// generateVexIngest generates a VEX ingest object from a CSAF vulnerability and other input data.
//
// The function maps CSAF data into a VEX ingest object for adding to the vulnerability graph.
// It then tries to find the package for the product ID to add to ingest.
// If it can't be found, it then returns nil, otherwise it returns a pointer to the VEX ingest object.
func (c *csafParser) generateVexIngest(ctx context.Context, vulnInput *generated.VulnerabilityInputSpec, csafVuln *csaf.Vulnerability, status string, product_id string) *assembler.VexIngest {
	logger := logging.FromContext(ctx)
	vi := &assembler.VexIngest{}

	vd := generated.VexStatementInputSpec{}
	vd.KnownSince = c.csaf.Document.Tracking.CurrentReleaseDate
	vd.Origin = c.csaf.Document.Tracking.ID
	vd.VexJustification = generated.VexJustificationNotProvided

	if vexStatus, ok := vexStatusMap[status]; ok {
		vd.Status = vexStatus
	}

	var statement *string
	if vd.Status == generated.VexStatusNotAffected {
		statement = findImpactStatement(csafVuln, product_id)
	} else {
		statement = findActionStatement(csafVuln, product_id)
	}

	if statement != nil {
		vd.Statement = *statement
	}

	for _, flag := range csafVuln.Flags {
		found := false
		for _, pid := range flag.ProductIDs {
			if pid == product_id {
				found = true
			}
		}
		if found {
			if just, ok := justificationsMap[flag.Label]; ok {
				vd.VexJustification = just
			}
		}
	}

	vi.VexData = &vd
	vi.Vulnerability = vulnInput

	pkg, purl, err := c.findPkgSpec(ctx, product_id)
	if err != nil {
		logger.Warnf("[csaf] unable to locate package for not-affected product %s", product_id)
		return nil
	}
	vi.Pkg = pkg
	c.identifierStrings.PurlStrings = append(c.identifierStrings.PurlStrings, purl)

	return vi
}

// GetPredicates generates the VEX and CertifyVuln predicates for the CSAF document.
//
// It returns a pointer to an assembler.IngestPredicates struct containing the
// generated VEX and CertifyVuln predicates.
func (c *csafParser) GetPredicates(ctx context.Context) *assembler.IngestPredicates {
	rv := &assembler.IngestPredicates{}
	var vis []assembler.VexIngest
	var cvs []assembler.CertifyVulnIngest

	for _, v := range c.csaf.Vulnerabilities {
		vuln, err := helpers.CreateVulnInput(v.CVE)
		if err != nil {
			return nil
		}

		statuses := []string{"fixed", "known_not_affected", "known_affected", "first_affected", "first_fixed", "last_affected", "recommended", "under_investigation"}
		for _, status := range statuses {
			products := v.ProductStatus[status]
			for _, product := range products {
				// a vendor can recommend a version that is still affected
				// (CSAF 2.0 section 6.1.6), the affected status wins then
				if status == "recommended" && listedAsAffected(v.ProductStatus, product) {
					continue
				}
				vi := c.generateVexIngest(ctx, vuln, &v, status, product)
				if vi == nil {
					continue
				}

				switch status {
				case "known_affected", "under_investigation":
					vulnData := generated.ScanMetadataInput{
						TimeScanned: c.csaf.Document.Tracking.CurrentReleaseDate,
					}
					cv := assembler.CertifyVulnIngest{
						Pkg:           vi.Pkg,
						Vulnerability: vuln,
						VulnData:      &vulnData,
					}
					cvs = append(cvs, cv)
				case "known_not_affected", "fixed", "recommended":
					vulnData := generated.ScanMetadataInput{
						TimeScanned: c.csaf.Document.Tracking.CurrentReleaseDate,
					}
					noVuln := generated.VulnerabilityInputSpec{
						Type: "NoVuln",
					}
					cv := assembler.CertifyVulnIngest{
						Pkg:           vi.Pkg,
						Vulnerability: &noVuln,
						VulnData:      &vulnData,
					}
					cvs = append(cvs, cv)
				}
				vis = append(vis, *vi)
			}
		}
	}
	rv.Vex = vis
	rv.CertifyVuln = cvs
	return rv
}

// listedAsAffected reports whether the product is also listed under one of the
// affected statuses of the vulnerability.
func listedAsAffected(productStatus map[string][]string, product string) bool {
	for _, status := range []string{"known_affected", "first_affected", "last_affected"} {
		if slices.Contains(productStatus[status], product) {
			return true
		}
	}
	return false
}
