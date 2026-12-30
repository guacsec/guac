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

package open_vex

import (
	"context"
	"fmt"
	"time"

	json "github.com/json-iterator/go"
	"github.com/openvex/go-vex/pkg/vex"

	"github.com/guacsec/guac/pkg/assembler"
	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	"github.com/guacsec/guac/pkg/assembler/helpers"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/ingestor/parser/common"
)

var (
	justificationsMap = map[vex.Justification]generated.VexJustification{
		vex.ComponentNotPresent:                         generated.VexJustificationComponentNotPresent,
		vex.VulnerableCodeNotPresent:                    generated.VexJustificationVulnerableCodeNotPresent,
		vex.VulnerableCodeNotInExecutePath:              generated.VexJustificationVulnerableCodeNotInExecutePath,
		vex.VulnerableCodeCannotBeControlledByAdversary: generated.VexJustificationVulnerableCodeCannotBeControlledByAdversary,
		vex.InlineMitigationsAlreadyExist:               generated.VexJustificationInlineMitigationsAlreadyExist,
	}

	vexStatusMap = map[vex.Status]generated.VexStatus{
		vex.StatusNotAffected:        generated.VexStatusNotAffected,
		vex.StatusAffected:           generated.VexStatusAffected,
		vex.StatusFixed:              generated.VexStatusFixed,
		vex.StatusUnderInvestigation: generated.VexStatusUnderInvestigation,
	}
)

type openVEXParser struct {
	identifierStrings *common.IdentifierStrings
	vis               []assembler.VexIngest
	cvs               []assembler.CertifyVulnIngest
}

func NewOpenVEXParser() common.DocumentParser {
	return &openVEXParser{
		identifierStrings: &common.IdentifierStrings{},
	}
}

// initializeOpenVEXParser clears out all values for the next iteration
func (c *openVEXParser) initializeOpenVEXParser() {
	c.vis = make([]assembler.VexIngest, 0)
	c.cvs = make([]assembler.CertifyVulnIngest, 0)
	c.identifierStrings = &common.IdentifierStrings{}
}

// Parse breaks out the document into the graph components
func (c *openVEXParser) Parse(ctx context.Context, doc *processor.Document) error {
	c.initializeOpenVEXParser()
	var openVex *vex.VEX
	err := json.Unmarshal(doc.Blob, &openVex)
	if err != nil {
		return fmt.Errorf("failed to unmarshal openVEX document: %w", err)
	}

	// The timestamp is only required per statement, so a document without statements
	// is ingested as is, even when it has no timestamp either.
	for _, s := range openVex.Statements {
		knownSince, err := statementTimestamp(openVex, &s)
		if err != nil {
			return err
		}

		vuln, err := helpers.CreateVulnInput(string(s.Vulnerability.Name))
		if err != nil {
			return fmt.Errorf("failed to create vulnerability input: %w", err)
		}

		vi, err := c.generateVexIngest(vuln, &s, string(s.Status), openVex, knownSince)
		if err != nil {
			return fmt.Errorf("failed to generate vex ingest: %w", err)
		}

		for _, ingest := range vi {
			c.vis = append(c.vis, ingest)

			if s.Status == vex.StatusAffected || s.Status == vex.StatusUnderInvestigation {
				vulnData := generated.ScanMetadataInput{
					TimeScanned: knownSince,
				}
				cv := assembler.CertifyVulnIngest{
					Pkg:           ingest.Pkg,
					Vulnerability: vuln,
					VulnData:      &vulnData,
				}
				c.cvs = append(c.cvs, cv)
			}
		}
	}

	return nil
}

// GetIdentities gets the identity node from the document if they exist
func (c *openVEXParser) GetIdentities(ctx context.Context) []common.TrustInformation {
	return nil
}

func (c *openVEXParser) GetIdentifiers(ctx context.Context) (*common.IdentifierStrings, error) {
	// filter our duplicate identifiers
	common.RemoveDuplicateIdentifiers(c.identifierStrings)
	return c.identifierStrings, nil
}

// statementTimestamp returns when the statement was known to be true. OpenVEX lets a
// statement carry its own timestamp and otherwise inherits the document's, which the
// spec requires; a document without either is rejected instead of ingested undated.
func statementTimestamp(openVex *vex.VEX, s *vex.Statement) (time.Time, error) {
	if s.Timestamp != nil {
		return *s.Timestamp, nil
	}
	if openVex.Timestamp != nil {
		return *openVex.Timestamp, nil
	}
	return time.Time{}, fmt.Errorf("openVEX statement for %s has no timestamp and the document has none", s.Vulnerability.Name)
}

func (c *openVEXParser) generateVexIngest(vulnInput *generated.VulnerabilityInputSpec, vexStatement *vex.Statement, status string, openVex *vex.VEX, knownSince time.Time) ([]assembler.VexIngest, error) {
	var vi []assembler.VexIngest

	for _, p := range vexStatement.Products {
		vd := generated.VexStatementInputSpec{}
		vd.KnownSince = knownSince
		vd.Origin = openVex.ID

		ingest := assembler.VexIngest{}

		if vexStatus, ok := vexStatusMap[vex.Status(status)]; ok {
			vd.Status = vexStatus
		} else {
			return nil, fmt.Errorf("invalid status for openVEX: %s", status)
		}

		switch vd.Status {
		case generated.VexStatusNotAffected:
			vd.Statement = vexStatement.ImpactStatement
		case generated.VexStatusAffected:
			vd.Statement = vexStatement.ActionStatement
		}

		if just, ok := justificationsMap[vexStatement.Justification]; ok {
			vd.VexJustification = just
		} else {
			vd.VexJustification = generated.VexJustificationNotProvided
		}

		ingest.VexData = &vd
		ingest.Vulnerability = vulnInput

		var err error
		if ingest.Pkg, err = helpers.PurlToPkg(p.ID); err != nil {
			return nil, err
		}

		c.identifierStrings.PurlStrings = append(c.identifierStrings.PurlStrings, p.ID)

		vi = append(vi, ingest)
	}

	return vi, nil
}

func (c *openVEXParser) GetPredicates(ctx context.Context) *assembler.IngestPredicates {
	return &assembler.IngestPredicates{
		Vex:         c.vis,
		CertifyVuln: c.cvs,
	}
}
