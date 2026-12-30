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

package cyclonedx

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	jsoniter "github.com/json-iterator/go"

	"github.com/guacsec/guac/pkg/assembler"
	model "github.com/guacsec/guac/pkg/assembler/clients/generated"
	asmhelpers "github.com/guacsec/guac/pkg/assembler/helpers"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/ingestor/parser/common"
	"github.com/guacsec/guac/pkg/logging"
)

var json = jsoniter.ConfigCompatibleWithStandardLibrary

var zeroTime = time.Unix(0, 0).UTC()

var vexStatusMap = map[cdx.ImpactAnalysisState]model.VexStatus{
	cdx.IASResolved:             model.VexStatusFixed,
	cdx.IASExploitable:          model.VexStatusAffected,
	cdx.IASInTriage:             model.VexStatusUnderInvestigation,
	cdx.IASNotAffected:          model.VexStatusNotAffected,
	cdx.IASResolvedWithPedigree: model.VexStatusFixed,
	cdx.IASFalsePositive:        model.VexStatusNotAffected,
}

var justificationsMap = map[cdx.ImpactAnalysisJustification]model.VexJustification{
	cdx.IAJCodeNotPresent:   model.VexJustificationVulnerableCodeNotPresent,
	cdx.IAJCodeNotReachable: model.VexJustificationVulnerableCodeNotInExecutePath,
}

type cyclonedxParser struct {
	doc               *processor.Document
	packagePackages   map[componentIdentity][]*model.PkgInputSpec
	packageArtifacts  map[componentIdentity][]*model.ArtifactInputSpec
	packageLegals     map[componentIdentity][]*model.CertifyLegalInputSpec
	licenseInLine     map[string]string
	identifierStrings *common.IdentifierStrings
	cdxBom            *cdx.BOM
	vulnData          vulnData
	timestamp         time.Time
	rootIdentity      componentIdentity
	anonymousCount    int
}

// componentIdentity is the internal identity of a CycloneDX component.
// Explicit bom-ref values live in the bomRef field; components without the
// optional bom-ref receive an ordinal in a separate field. Because explicit
// references and anonymous components occupy different fields, an explicit
// bom-ref string can never collide with an internally generated identity and
// no naming convention for synthetic reference strings is required.
type componentIdentity struct {
	bomRef  string
	ordinal int
}

func (c *cyclonedxParser) identityFor(bomRef string) componentIdentity {
	if bomRef != "" {
		return componentIdentity{bomRef: bomRef}
	}
	c.anonymousCount++
	return componentIdentity{ordinal: c.anonymousCount}
}

// explicitIdentity returns the identity namespace for an explicit bom-ref.
// Dependency and vulnerability references are only resolved through this
// namespace; components without bom-ref are never matched by arbitrary text.
func explicitIdentity(bomRef string) (componentIdentity, bool) {
	if bomRef == "" {
		return componentIdentity{}, false
	}
	return componentIdentity{bomRef: bomRef}, true
}

type vulnData struct {
	vulnMetadata []assembler.VulnMetadataIngest
	certifyVuln  []assembler.CertifyVulnIngest
	vex          []assembler.VexIngest
}

var errUnsupportedLicenseVersion error = errors.New("GUAC CycloneDX license ingestion currently only support CycloneDX v1.5")

func NewCycloneDXParser() common.DocumentParser {
	return &cyclonedxParser{
		packagePackages:   map[componentIdentity][]*model.PkgInputSpec{},
		packageArtifacts:  map[componentIdentity][]*model.ArtifactInputSpec{},
		packageLegals:     map[componentIdentity][]*model.CertifyLegalInputSpec{},
		licenseInLine:     map[string]string{},
		identifierStrings: &common.IdentifierStrings{},
	}
}

// initializeCDXParser clears out all values for the next iteration
func (c *cyclonedxParser) initializeCDXParser() {
	c.doc = nil
	c.packagePackages = map[componentIdentity][]*model.PkgInputSpec{}
	c.packageArtifacts = map[componentIdentity][]*model.ArtifactInputSpec{}
	c.packageLegals = map[componentIdentity][]*model.CertifyLegalInputSpec{}
	c.licenseInLine = map[string]string{}
	c.identifierStrings = &common.IdentifierStrings{}
	c.cdxBom = nil
	c.vulnData = vulnData{}
	c.timestamp = time.Now()
	c.rootIdentity = componentIdentity{}
	c.anonymousCount = 0
}

// Parse breaks out the document into the graph components
func (c *cyclonedxParser) Parse(ctx context.Context, doc *processor.Document) error {
	c.initializeCDXParser()
	c.doc = doc
	cdxBom, err := ParseCycloneDXBOM(doc)
	if err != nil {
		return fmt.Errorf("failed to parse cyclonedx BOM: %w", err)
	}
	c.cdxBom = cdxBom

	if err := c.getTopLevelPackage(); err != nil {
		return err
	}
	if err := c.getPackages(); err != nil {
		return err
	}
	if err := c.getVulnerabilities(ctx); err != nil {
		return err
	}

	return nil
}

// GetIdentities gets the identity node from the document if they exist
func (c *cyclonedxParser) GetIdentities(ctx context.Context) []common.TrustInformation {
	return nil
}

func (c *cyclonedxParser) getTopLevelPackage() error {
	if c.cdxBom.Metadata == nil {
		return nil
	}

	if c.cdxBom.Metadata.Timestamp == "" {
		// set the time to zero time if timestamp is not provided
		c.timestamp = zeroTime
	} else {
		timestamp, err := time.Parse(time.RFC3339, c.cdxBom.Metadata.Timestamp)
		if err != nil {
			return fmt.Errorf("SPDX document had invalid created time %q : %w", c.cdxBom.Metadata.Timestamp, err)
		}
		c.timestamp = timestamp
	}

	if c.cdxBom.Metadata.Component != nil {
		rootIdentity := c.identityFor(c.cdxBom.Metadata.Component.BOMRef)
		c.rootIdentity = rootIdentity
		purl := c.cdxBom.Metadata.Component.PackageURL
		if c.cdxBom.Metadata.Component.PackageURL == "" {
			switch c.cdxBom.Metadata.Component.Type {
			case cdx.ComponentTypeContainer:
				purl = parseContainerType(c.cdxBom.Metadata.Component.Name, c.cdxBom.Metadata.Component.Version, true)
			case cdx.ComponentTypeFile:
				// example: file type ("/home/work/test/build/webserver")
				purl = guacCDXFilePurl(c.cdxBom.Metadata.Component.Name, c.cdxBom.Metadata.Component.Version, true)
			default:
				purl = guacCDXPkgPurl(c.cdxBom.Metadata.Component.Name, c.cdxBom.Metadata.Component.Version, "", true)
			}
		}

		topPackage, err := asmhelpers.PurlToPkg(purl)
		if err != nil {
			return err
		}
		c.identifierStrings.PurlStrings = append(c.identifierStrings.PurlStrings, purl)

		c.packagePackages[rootIdentity] = append(c.packagePackages[rootIdentity], topPackage)

		// if checksums exists create an artifact for each of them
		if c.cdxBom.Metadata.Component.Hashes != nil {
			for _, checksum := range *c.cdxBom.Metadata.Component.Hashes {
				artifact := &model.ArtifactInputSpec{
					Algorithm: strings.ToLower(string(checksum.Algorithm)),
					Digest:    checksum.Value,
				}
				c.packageArtifacts[rootIdentity] = append(c.packageArtifacts[rootIdentity], artifact)
			}
		}

		// get top level licenses
		if c.cdxBom.Metadata.Component != nil {
			if err := c.getLicenseInformationWithIdentity(*c.cdxBom.Metadata.Component, rootIdentity); err != nil {
				return fmt.Errorf("failed to get license information for top level package with error: %w", err)
			}
		}
		if err := traverseComponents(c, c.cdxBom.Metadata.Component.Components); err != nil {
			return fmt.Errorf("failed to parse nested components of top level package: %w", err)
		}
		return nil
	} else {
		// currently GUAC does not support CycloneDX component field in metadata or the BOM ref being nil.
		// see https://github.com/guacsec/guac/issues/976 for more details.
		return fmt.Errorf("guac currently does not support CycloneDX component field in metadata or the BOM ref being nil. See issue #976 for more details")
	}
}

func parseContainerType(name string, version string, topLevel bool) string {
	splitImage := strings.Split(name, "/")
	splitTag := strings.Split(splitImage[len(splitImage)-1], ":")
	var repositoryURL string
	var tag string

	switch len(splitImage) {
	case 3:
		repositoryURL = splitImage[0] + "/" + splitImage[1] + "/" + splitTag[0]
	case 2:
		repositoryURL = splitImage[0] + "/" + splitTag[0]
	case 1:
		repositoryURL = splitImage[0]
	default:
		repositoryURL = ""
	}

	if len(splitTag) == 2 {
		tag = splitTag[1]
	}
	if repositoryURL != "" {
		return guacCDXPkgPurl(repositoryURL, version, tag, topLevel)
	} else {
		return guacCDXPkgPurl(name, version, tag, topLevel)
	}
}

func (c *cyclonedxParser) getPackages() error {
	return traverseComponents(c, c.cdxBom.Components)
}

func traverseComponents(c *cyclonedxParser, components *[]cdx.Component) error {
	if components != nil {
		for _, comp := range *components {
			// skipping over the "operating-system" type as it does not contain
			// the required purl for package node. Currently there is no use-case
			// to capture OS for GUAC.
			if comp.Type == cdx.ComponentTypeOS {
				continue
			}

			purl := comp.PackageURL
			if purl == "" {
				switch comp.Type {
				case cdx.ComponentTypeContainer:
					purl = parseContainerType(comp.Name, comp.Version, false)
				case cdx.ComponentTypeFile:
					purl = guacCDXFilePurl(comp.Name, comp.Version, false)
				default:
					purl = asmhelpers.GuacPkgPurl(comp.Name, &comp.Version)
				}
			}
			pkg, err := asmhelpers.PurlToPkg(purl)
			if err != nil {
				return err
			}
			identity := c.identityFor(comp.BOMRef)
			c.packagePackages[identity] = append(c.packagePackages[identity], pkg)
			c.identifierStrings.PurlStrings = append(c.identifierStrings.PurlStrings, purl)

			// if checksums exists create an artifact for each of them
			if comp.Hashes != nil {
				for _, checksum := range *comp.Hashes {
					artifact := &model.ArtifactInputSpec{
						Algorithm: strings.ToLower(string(checksum.Algorithm)),
						Digest:    checksum.Value,
					}
					c.packageArtifacts[identity] = append(c.packageArtifacts[identity], artifact)
				}
			}
			// get other component packages
			if err := c.getLicenseInformationWithIdentity(comp, identity); err != nil {
				return fmt.Errorf("failed to get license information for component package with error: %w", err)
			}

			if err := traverseComponents(c, comp.Components); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *cyclonedxParser) getLicenseInformation(comp cdx.Component) error {
	return c.getLicenseInformationWithIdentity(comp, c.identityFor(comp.BOMRef))
}

func (c *cyclonedxParser) getLicenseInformationWithIdentity(comp cdx.Component, identity componentIdentity) error {
	// legal information from CDX component
	if comp.Licenses != nil {
		compLicenses := *comp.Licenses
		const justification string = "Found in CycloneDX document"

		if len(compLicenses) == 1 {
			if compLicenses[0].Expression != "" {
				cl := &model.CertifyLegalInputSpec{
					Justification:     justification,
					DeclaredLicense:   compLicenses[0].Expression,
					DiscoveredLicense: "",
					TimeScanned:       c.timestamp,
					Attribution:       comp.Copyright,
				}
				c.packageLegals[identity] = append(c.packageLegals[identity], cl)
			} else {
				// skip if the license is not set or the SPDX expression is not set
				if compLicenses[0].License == nil {
					return nil
				}
				license := getLicenseFromName(c, compLicenses[0])
				if license != "" {
					cl := &model.CertifyLegalInputSpec{
						Justification:     justification,
						DeclaredLicense:   license,
						DiscoveredLicense: "",
						TimeScanned:       c.timestamp,
						Attribution:       comp.Copyright,
					}
					c.packageLegals[identity] = append(c.packageLegals[identity], cl)
				}
			}
		} else {
			var licenses []string
			for _, compLicense := range compLicenses {
				// having multiple expressions is not valid per v1.5 so we currently do not support any
				// version below it.
				if compLicense.Expression != "" {
					return errUnsupportedLicenseVersion
				}
				// skip if the license is not set or the SPDX expression is not set
				if compLicense.License == nil {
					continue
				}
				// a license entry with neither a usable name nor an ID yields an
				// empty string, which would otherwise be joined into the expression
				license := getLicenseFromName(c, compLicense)
				if license == "" {
					continue
				}
				licenses = append(licenses, license)
			}
			if len(licenses) > 0 {
				cl := &model.CertifyLegalInputSpec{
					Justification:     justification,
					DeclaredLicense:   common.CombineLicense(licenses),
					DiscoveredLicense: "",
					TimeScanned:       c.timestamp,
					Attribution:       comp.Copyright,
				}
				c.packageLegals[identity] = append(c.packageLegals[identity], cl)
			}
		}
	}
	return nil
}

func getLicenseFromName(c *cyclonedxParser, compLicense cdx.LicenseChoice) string {
	var license string
	if compLicense.License.Name != "" && compLicense.License.Name != "UNKNOWN" {
		if compLicense.License.Text != nil {
			license = common.HashLicense(compLicense.License.Name)
			c.licenseInLine[license] = compLicense.License.Text.Content
		} else if compLicense.License.BOMRef != "" {
			license = compLicense.License.BOMRef
		} else {
			license = common.HashLicense(compLicense.License.Name)
		}
	} else {
		license = compLicense.License.ID
	}
	return license
}

func ParseCycloneDXBOM(doc *processor.Document) (*cdx.BOM, error) {
	bom := cdx.BOM{}
	switch doc.Format {
	case processor.FormatJSON:
		if err := json.Unmarshal(doc.Blob, &bom); err != nil {
			return nil, err
		}
	case processor.FormatXML:
		if err := xml.Unmarshal(doc.Blob, &bom); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unrecognized CycloneDX format %s", doc.Format)
	}
	return &bom, nil
}

func (c *cyclonedxParser) GetIdentifiers(ctx context.Context) (*common.IdentifierStrings, error) {
	// filter our duplicate identifiers
	common.RemoveDuplicateIdentifiers(c.identifierStrings)
	return c.identifierStrings, nil
}

func getArtifactInput(subject string) (*model.ArtifactInputSpec, error) {
	split := strings.Split(subject, ":")
	if len(split) != 2 {
		return nil, fmt.Errorf("failed to parse subject: %s. Needs to be in algorithm:digest form", subject)
	}
	artifactInput := &model.ArtifactInputSpec{
		Algorithm: strings.ToLower(split[0]),
		Digest:    strings.ToLower(split[1]),
	}
	return artifactInput, nil
}

func (c *cyclonedxParser) GetPredicates(ctx context.Context) *assembler.IngestPredicates {
	logger := logging.FromContext(ctx)
	preds := &assembler.IngestPredicates{}
	var topLevelArts []*model.ArtifactInputSpec
	var topLevelPkgs []*model.PkgInputSpec
	var rootIdentity componentIdentity

	if c.cdxBom.Metadata != nil && c.cdxBom.Metadata.Component != nil {
		rootIdentity = c.rootIdentity
		if c.cdxBom.Metadata.Component.Type == cdx.ComponentTypeContainer {
			if pkgs, exists := c.packagePackages[rootIdentity]; exists {
				topLevelPkgs = append(topLevelPkgs, pkgs...)
			}

			if len(topLevelPkgs) > 0 && topLevelPkgs[0].Version != nil && *topLevelPkgs[0].Version != "" {
				artInput, err := getArtifactInput(*topLevelPkgs[0].Version)
				if err != nil {
					logger.Infof("CDX artifact was not parsable: %v", err)
				} else {
					topLevelArts = append(topLevelArts, artInput)
					// append to packageArtifacts so that isOccurrence is created
					c.packageArtifacts[rootIdentity] = append(c.packageArtifacts[rootIdentity], artInput)
					logger.Infof("getArtInput %v", artInput)
				}
			}
		} else {
			topLevelArts = c.packageArtifacts[rootIdentity]
			topLevelPkgs = c.packagePackages[rootIdentity]
		}
	}

	// adding top level package edge manually for all depends on package
	// TODO: This is not based on the relationship so that can be inaccurate (can capture both direct and in-direct)...Remove this and be done below by the *c.cdxBom.Dependencies?
	// see https://github.com/CycloneDX/specification/issues/33
	if len(topLevelArts) > 0 || len(topLevelPkgs) > 0 {
		if c.cdxBom.Dependencies == nil {
			preds.IsDependency = append(preds.IsDependency, common.CreateTopLevelIsDeps(topLevelPkgs[0], packageGroupsByKey(c.packagePackages), nil, "top-level package GUAC heuristic connecting to each file/package")...)
		}

		if len(topLevelArts) > 0 {
			for _, topLevelArt := range topLevelArts {
				preds.HasSBOM = append(preds.HasSBOM, common.CreateTopLevelHasSBOMFromArtifact(topLevelArt, c.doc, c.cdxBom.SerialNumber, c.timestamp))
			}
		} else {
			preds.HasSBOM = append(preds.HasSBOM, common.CreateTopLevelHasSBOMFromPkg(topLevelPkgs[0], c.doc, c.cdxBom.SerialNumber, c.timestamp))
		}
	}

	for id := range c.packagePackages {
		for _, pkg := range c.packagePackages[id] {
			for _, art := range c.packageArtifacts[id] {
				preds.IsOccurrence = append(preds.IsOccurrence, assembler.IsOccurrenceIngest{
					Pkg:      pkg,
					Artifact: art,
					IsOccurrence: &model.IsOccurrenceInputSpec{
						Justification: "cdx package with checksum",
					},
				})
			}
		}
	}

	preds.Vex = c.vulnData.vex
	preds.VulnMetadata = c.vulnData.vulnMetadata
	preds.CertifyVuln = c.vulnData.certifyVuln
	// license information
	for id, cls := range c.packageLegals {
		for _, cl := range cls {
			dec := common.ParseLicenses(cl.DeclaredLicense, nil, c.licenseInLine)
			dis := common.ParseLicenses(cl.DiscoveredLicense, nil, c.licenseInLine)
			for _, pkg := range c.packagePackages[id] {
				cli := assembler.CertifyLegalIngest{
					Pkg:          pkg,
					Declared:     dec,
					Discovered:   dis,
					CertifyLegal: cl,
				}
				preds.CertifyLegal = append(preds.CertifyLegal, cli)
			}
		}
	}

	if c.cdxBom.Dependencies == nil {
		return preds
	}

	hasRoot := len(topLevelPkgs) > 0
	rootRef := ""
	if c.cdxBom.Metadata != nil && c.cdxBom.Metadata.Component != nil {
		rootRef = c.cdxBom.Metadata.Component.BOMRef
	}
	var reachable map[string]bool
	if hasRoot {
		reachable = c.reachablePackageRefs(rootRef)
	}
	accountForPackages := map[componentIdentity]bool{}

	// Note: some sboms do not account for all packages via c.cdxBom.Dependencies.
	// in that case they need to map to the top level package dependency.
	// accountForPackages is used to keep track of the packages that have been accounted for (isDep created).
	// These will be deleted from packagePackages map once complete and the remainder will be added as a dependency to the
	// top level package.
	for _, deps := range *c.cdxBom.Dependencies {
		dependencyType := model.DependencyTypeUnknown
		currIdentity, currExplicit := explicitIdentity(deps.Ref)
		if !currExplicit {
			continue
		}
		currPkg, found := c.packagePackages[currIdentity]
		if !found {
			continue
		}
		accountForPackages[currIdentity] = true
		switch {
		case hasRoot && deps.Ref == rootRef:
			dependencyType = model.DependencyTypeDirect
		case reachable[deps.Ref]:
			dependencyType = model.DependencyTypeIndirect
		case hasRoot:
			p, err := common.GetIsDep(topLevelPkgs[0], currPkg, []*model.PkgInputSpec{}, "top-level package GUAC heuristic connecting to each file/package", model.DependencyTypeUnknown)
			if err != nil {
				logger.Errorf("error generating CycloneDX edge %v", err)
				continue
			}
			if p != nil {
				preds.IsDependency = append(preds.IsDependency, *p)
			}
		}
		if deps.Dependencies != nil {
			for _, depPkgRef := range *deps.Dependencies {
				depIdentity, depExplicit := explicitIdentity(depPkgRef)
				if !depExplicit {
					continue
				}
				if depPkg, exist := c.packagePackages[depIdentity]; exist {
					accountForPackages[depIdentity] = true
					for _, packNode := range currPkg {
						p, err := common.GetIsDep(packNode, depPkg, []*model.PkgInputSpec{}, "CDX BOM Dependency", model.DependencyTypeDirect)
						if err != nil {
							logger.Errorf("error generating CycloneDX edge %v", err)
							continue
						}
						if p != nil {
							preds.IsDependency = append(preds.IsDependency, *p)
						}

						if hasRoot && deps.Ref != rootRef {
							justificationStr := "CDX BOM Dependency"
							if dependencyType == model.DependencyTypeUnknown {
								justificationStr = "top-level package GUAC heuristic connecting to each file/package"
							}
							p, err := common.GetIsDep(topLevelPkgs[0], depPkg, []*model.PkgInputSpec{}, justificationStr, dependencyType)
							if err != nil {
								logger.Errorf("error generating CycloneDX edge %v", err)
								continue
							}
							if p != nil {
								preds.IsDependency = append(preds.IsDependency, *p)
							}
						}
					}
				}
			}
		}
	}

	if !hasRoot {
		return preds
	}

	// remove all accounted for packages from packagePackages map to determine if there are any that still need to be accounted for
	for identity := range accountForPackages {
		delete(c.packagePackages, identity)
	}
	// create a isDependency with the remainder to the top level as an unknown dependency type.
	preds.IsDependency = append(preds.IsDependency, common.CreateTopLevelIsDeps(topLevelPkgs[0], packageGroupsByKey(c.packagePackages), nil, "top-level package GUAC heuristic connecting to each file/package")...)

	return preds
}

// reachablePackageRefs follows declared edges from the root independently of BOM entry order.
func (c *cyclonedxParser) reachablePackageRefs(rootRef string) map[string]bool {
	children := make(map[string][]string, len(*c.cdxBom.Dependencies))
	for _, dep := range *c.cdxBom.Dependencies {
		if dep.Dependencies != nil {
			children[dep.Ref] = append(children[dep.Ref], (*dep.Dependencies)...)
		}
	}

	reachable := map[string]bool{rootRef: true}
	pending := []string{rootRef}
	for len(pending) > 0 {
		last := len(pending) - 1
		ref := pending[last]
		pending = pending[:last]
		for _, child := range children[ref] {
			childIdentity, explicit := explicitIdentity(child)
			if !explicit {
				continue
			}
			if _, exists := c.packagePackages[childIdentity]; exists && !reachable[child] {
				reachable[child] = true
				pending = append(pending, child)
			}
		}
	}
	return reachable
}

// packageGroupsByKey converts identity-grouped packages into a temporary
// string-keyed map for the existing top-level heuristic helper. Keys carry no
// identity semantics; only the group values are consumed by the helper.
func packageGroupsByKey(groups map[componentIdentity][]*model.PkgInputSpec) map[string][]*model.PkgInputSpec {
	byKey := make(map[string][]*model.PkgInputSpec, len(groups))
	i := 0
	for _, pkgs := range groups {
		byKey[fmt.Sprintf("%d", i)] = pkgs
		i++
	}
	return byKey
}

func (c *cyclonedxParser) getVulnerabilities(ctx context.Context) error {
	logger := logging.FromContext(ctx)
	if c.cdxBom.Vulnerabilities == nil {
		logger.Debugf("no vulnerabilities found in CycloneDX BOM")
		return nil
	}
	for _, vulnerability := range *c.cdxBom.Vulnerabilities {
		vuln, err := asmhelpers.CreateVulnInput(vulnerability.ID)
		if err != nil {
			return fmt.Errorf("failed to create vuln input spec %v", err)
		}
		var vd model.VexStatementInputSpec
		publishedTime := zeroTime
		if vulnerability.Analysis != nil {
			if vexStatus, ok := vexStatusMap[vulnerability.Analysis.State]; ok {
				vd.Status = vexStatus
			} else {
				return fmt.Errorf("unknown vulnerability status %s", vulnerability.Analysis.State)
			}

			if vexJustification, ok := justificationsMap[vulnerability.Analysis.Justification]; ok {
				vd.VexJustification = vexJustification
			} else {
				vd.VexJustification = model.VexJustificationNotProvided
			}

			if vulnerability.Published != "" {
				publishedTime, err = time.Parse(time.RFC3339, vulnerability.Published)
				if err != nil {
					return fmt.Errorf("failed to pase time: %s, with error: %w", vulnerability.Published, err)
				}
			}
			vd.KnownSince = publishedTime
			vd.Statement = vulnerability.Description

			// Extract StatusNotes from analysis detail field.
			// This applies to all analysis states including resolved_with_pedigree and false_positive.
			if vulnerability.Analysis.Detail != "" {
				vd.StatusNotes = vulnerability.Analysis.Detail
			} else if vulnerability.Analysis.Response != nil {
				var response []string
				for _, res := range *vulnerability.Analysis.Response {
					response = append(response, string(res))
				}
				vd.StatusNotes = strings.Join(response, ",")
			} else if vulnerability.Analysis.State != cdx.IASResolved &&
				vulnerability.Analysis.State != cdx.IASExploitable &&
				vulnerability.Analysis.State != cdx.IASInTriage &&
				vulnerability.Analysis.State != cdx.IASNotAffected {
				// Only preserve the CDX state enum information if it's not one of the original 4 states, since those provide additional context beyond what's already captured in vd.Status
				// Original states: IASResolved, IASExploitable, IASInTriage, IASNotAffected
				vd.StatusNotes = fmt.Sprintf("CDX state: %s", string(vulnerability.Analysis.State))
			} else if vulnerability.Detail != "" {
				vd.StatusNotes = vulnerability.Detail
			}
		} else {
			vd = model.VexStatementInputSpec{
				// if status not specified, assume affected
				Status:           model.VexStatusAffected,
				VexJustification: model.VexJustificationNotProvided,
				KnownSince:       publishedTime,
				StatusNotes:      vulnerability.Detail,
				Statement:        vulnerability.Description,
			}
		}

		var foundVexIngest []assembler.VexIngest
		if vulnerability.Affects != nil {
			for _, affect := range *vulnerability.Affects {
				vi, err := c.getAffectedPackages(ctx, vuln, vd, affect)
				if err != nil {
					return fmt.Errorf("failed to get affected packages for vulnerability %s - %v", vulnerability.ID, err)
				}
				foundVexIngest = append(foundVexIngest, vi...)
			}
		} else {
			if strings.Contains(vulnerability.BOMRef, "pkg:") {
				if identity, explicit := explicitIdentity(vulnerability.BOMRef); explicit {
					for _, foundPkgElement := range c.packagePackages[identity] {
						foundVexIngest = append(foundVexIngest, assembler.VexIngest{VexData: &vd, Vulnerability: vuln, Pkg: foundPkgElement})
					}
				}
			}
		}

		c.vulnData.vex = append(c.vulnData.vex, foundVexIngest...)

		for _, v := range foundVexIngest {
			if v.VexData.Status == model.VexStatusAffected || v.VexData.Status == model.VexStatusUnderInvestigation {
				cv := assembler.CertifyVulnIngest{
					Vulnerability: vuln,
					VulnData: &model.ScanMetadataInput{
						TimeScanned: v.VexData.KnownSince,
					},
					Pkg: v.Pkg,
				}
				c.vulnData.certifyVuln = append(c.vulnData.certifyVuln, cv)
			}
		}

		if vulnerability.Ratings != nil {
			for _, vulnRating := range *vulnerability.Ratings {
				if vulnRating.Method != "" {
					var score float64 = 0
					if vulnRating.Score != nil {
						score = *vulnRating.Score
					}
					vm := assembler.VulnMetadataIngest{
						Vulnerability: vuln,
						VulnMetadata: &model.VulnerabilityMetadataInputSpec{
							ScoreType:  model.VulnerabilityScoreType(vulnRating.Method),
							ScoreValue: score,
							Timestamp:  publishedTime,
						},
					}
					c.vulnData.vulnMetadata = append(c.vulnData.vulnMetadata, vm)
				} else {
					logger.Debugf("vulnerability method not specified in cdx sbom: %s, skipping", c.doc.SourceInformation.DocumentRef)
				}
			}
		}
	}
	return nil
}

// Get package name and range versions to create package input spec for the affected packages.
func (c *cyclonedxParser) getAffectedPackages(ctx context.Context, vulnInput *model.VulnerabilityInputSpec, vexData model.VexStatementInputSpec, affectsObj cdx.Affects) ([]assembler.VexIngest, error) {
	logger := logging.FromContext(ctx)
	pkgRef := affectsObj.Ref

	var foundVexIngest []assembler.VexIngest

	if identity, explicit := explicitIdentity(affectsObj.Ref); explicit {
		for _, foundPkgElement := range c.packagePackages[identity] {
			foundVexIngest = append(foundVexIngest, assembler.VexIngest{VexData: &vexData, Vulnerability: vulnInput, Pkg: foundPkgElement})
		}
	}

	if len(foundVexIngest) > 0 {
		return foundVexIngest, nil
	}

	// split ref using # as delimiter.
	pkgRefInfo := strings.Split(pkgRef, "#")
	if len(pkgRefInfo) != 2 {
		return nil, fmt.Errorf("malformed affected-package reference: %q", affectsObj.Ref)
	}
	pkdIdentifier := pkgRefInfo[1]

	// check whether the ref contains a purl
	if strings.Contains(pkdIdentifier, "pkg:") {
		pkg, err := asmhelpers.PurlToPkg(pkdIdentifier)
		if err != nil {
			return nil, fmt.Errorf("unable to create package input spec: %v", err)
		}
		c.identifierStrings.PurlStrings = append(c.identifierStrings.PurlStrings, pkdIdentifier)
		return []assembler.VexIngest{{VexData: &vexData, Vulnerability: vulnInput, Pkg: pkg}}, nil
	}

	if affectsObj.Range == nil {
		return nil, fmt.Errorf("no vulnerable components found for ref %q", affectsObj.Ref)
	}

	var viList []assembler.VexIngest
	if affectsObj.Range != nil {
		for _, affect := range *affectsObj.Range {
			// TODO: Handle package range versions (see - https://github.com/CycloneDX/bom-examples/blob/master/VEX/CISA-Use-Cases/Case-8/vex.json#L42)
			if affect.Range != "" {
				logger.Debugf("[cdx vex] package range versions not supported yet: %q", affect.Range)
				continue
			}
			if affect.Version == "" {
				return nil, fmt.Errorf("no version found for package ref %q", pkgRef)
			}
			vi := &assembler.VexIngest{
				VexData:       &vexData,
				Vulnerability: vulnInput,
			}

			// create guac specific identifier string using affected package name and version.
			pkgID := guacCDXPkgPurl(pkdIdentifier, affect.Version, "", false)
			pkg, err := asmhelpers.PurlToPkg(pkgID)
			if err != nil {
				return nil, fmt.Errorf("unable to create package input spec from guac pkg purl: %v", err)
			}
			vi.Pkg = pkg
			viList = append(viList, *vi)
			c.identifierStrings.PurlStrings = append(c.identifierStrings.PurlStrings, pkgID)
		}
	}

	return viList, nil
}

func guacCDXFilePurl(fileName string, version string, topLevel bool) string {
	escapedName := asmhelpers.SanitizeString(fileName)
	if topLevel {
		if version != "" {
			splitVersion := strings.Split(version, ":")
			if len(splitVersion) == 2 {
				s := fmt.Sprintf("pkg:guac/cdx/"+"%s:%s", strings.ToLower(splitVersion[0]), splitVersion[1])
				s += fmt.Sprintf("?filename=%s", escapedName)
				return s
			}
		}
		if strings.HasPrefix(escapedName, "/") {
			return fmt.Sprintf("pkg:guac/cdx%s", escapedName)
		} else {
			return fmt.Sprintf("pkg:guac/cdx/%s", escapedName)
		}
	} else {
		if version != "" {
			splitVersion := strings.Split(version, ":")
			if len(splitVersion) == 2 {
				return asmhelpers.GuacFilePurl(splitVersion[0], splitVersion[1], &escapedName)
			}
		}
		if strings.HasPrefix(escapedName, "/") {
			return fmt.Sprintf("pkg:guac/files%s", escapedName)
		} else {
			return fmt.Sprintf("pkg:guac/files/%s", escapedName)
		}
	}
}

func guacCDXPkgPurl(componentName string, version string, tag string, topLevel bool) string {
	purl := ""
	typeNamespaceString := ""
	escapedName := asmhelpers.SanitizeString(componentName)
	if topLevel {
		typeNamespaceString = "pkg:guac/cdx/"
	} else {
		typeNamespaceString = asmhelpers.PurlPkgGuac
	}
	if version != "" && tag != "" {
		purl = typeNamespaceString + escapedName + "@" + version + "?tag=" + tag
	} else if version != "" {
		purl = typeNamespaceString + escapedName + "@" + version
	} else if tag != "" {
		purl = typeNamespaceString + escapedName + "?tag=" + tag
	} else {
		purl = typeNamespaceString + escapedName
	}
	return purl
}
