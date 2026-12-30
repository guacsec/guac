////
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

package osv

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	"github.com/guacsec/guac/pkg/certifier"
	attestation_vuln "github.com/guacsec/guac/pkg/certifier/attestation/vuln"
	"github.com/guacsec/guac/pkg/certifier/components/root_package"
	"github.com/guacsec/guac/pkg/clients"
	"github.com/guacsec/guac/pkg/events"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/logging"
	"github.com/guacsec/guac/pkg/metrics"
	"github.com/guacsec/guac/pkg/version"

	attestationv1 "github.com/in-toto/attestation/go/v1"
	jsoniter "github.com/json-iterator/go"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
	"osv.dev/bindings/go/api"
	"osv.dev/bindings/go/osvdev"
	"osv.dev/bindings/go/osvdevexperimental"
)

var (
	json              = jsoniter.ConfigCompatibleWithStandardLibrary
	rateLimit         = 10000
	rateLimitInterval = 30 * time.Second
	osvBaseURL        = osvdev.DefaultBaseURL
)

const (
	URI          string = "osv.dev"
	VERSION      string = "0.0.14"
	INVOC_URI    string = "guac"
	PRODUCER_ID  string = "guacsec/guac"
	OSVCollector string = "osv_certifier"

	// OSVQueryErrorsCounter tracks failed batch queries to OSV.
	OSVQueryErrorsCounter = "osv_query_errors"
)

var ErrOSVComponenetTypeMismatch error = errors.New("rootComponent type is not []*root_package.PackageNode")

var registerMetricsOnce sync.Once

type osvCertifier struct {
	osvHTTPClient             *http.Client
	withVulnerabilityMetadata bool
	Metrics                   metrics.MetricCollector
}

type CertifierOpts func(*osvCertifier)

func WithVulnerabilityMetadata() CertifierOpts {
	return func(oc *osvCertifier) {
		oc.withVulnerabilityMetadata = true
	}
}

// WithMetrics wires m into the certifier. Call RegisterMetrics once first.
func WithMetrics(m metrics.MetricCollector) CertifierOpts {
	return func(oc *osvCertifier) {
		oc.Metrics = m
	}
}

// RegisterMetrics is safe to call multiple times; it only registers once.
func RegisterMetrics(ctx context.Context, m metrics.MetricCollector) error {
	var err error
	registerMetricsOnce.Do(func() {
		if _, regErr := m.RegisterCounter(ctx, OSVQueryErrorsCounter); regErr != nil {
			err = fmt.Errorf("failed to register counter for osv query errors: %w", regErr)
		}
	})
	return err
}

// NewOSVCertificationParser initializes the OSVCertifier
func NewOSVCertificationParser(opts ...CertifierOpts) certifier.Certifier {
	limiter := rate.NewLimiter(rate.Every(rateLimitInterval), rateLimit)
	transport := clients.NewRateLimitedTransport(version.UATransport, limiter)
	client := &http.Client{Transport: transport}

	o := &osvCertifier{
		osvHTTPClient: client,
	}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// CertifyComponent takes in the root component from the gauc database and does a recursive scan
// to generate vulnerability attestations
func (o *osvCertifier) CertifyComponent(ctx context.Context, rootComponent interface{}, docChannel chan<- *processor.Document) error {
	packageNodes, ok := rootComponent.([]*root_package.PackageNode)
	if !ok {
		return ErrOSVComponenetTypeMismatch
	}

	var purls []string
	for _, node := range packageNodes {
		purls = append(purls, node.Purl)
	}

	if _, err := EvaluateOSVResponse(ctx, o.osvHTTPClient, purls, docChannel, o.withVulnerabilityMetadata); err != nil {
		if o.Metrics != nil {
			if metricsErr := o.Metrics.AddCounter(ctx, OSVQueryErrorsCounter, 1); metricsErr != nil {
				logging.FromContext(ctx).Debugf("failed to record osv query error metric: %v", metricsErr)
			}
		}
		return fmt.Errorf("could not generate document from OSV results: %w", err)
	}
	return nil
}

func newOSVClient(client *http.Client) *osvdev.OSVClient {
	if client == nil {
		client = http.DefaultClient
	}
	cfg := osvdev.DefaultConfig()
	cfg.UserAgent = version.UserAgent
	return &osvdev.OSVClient{
		HTTPClient:  client,
		Config:      cfg,
		BaseHostURL: osvBaseURL,
	}
}

// EvaluateOSVResponse takes a list of purls and batch queries OSV for vulnerability information
func EvaluateOSVResponse(ctx context.Context, client *http.Client, purls []string, docChannel chan<- *processor.Document, withVulnerabilityMetadata bool) ([]*processor.Document, error) {
	queries := make([]*api.Query, 0, len(purls))
	packMap := make(map[string]struct{}, len(purls))

	for _, purl := range purls {
		// skip any purls that are generated by GUAC as they will not be found in OSV
		if strings.Contains(purl, "pkg:guac") {
			continue
		}
		if _, ok := packMap[purl]; !ok {
			queries = append(queries, &api.Query{
				Package: &osvschema.Package{
					Purl: purl,
				},
			})
			packMap[purl] = struct{}{}
		}
	}

	if len(queries) == 0 {
		return nil, nil
	}

	osvClient := newOSVClient(client)
	resp, err := osvdevexperimental.BatchQueryPaging(ctx, osvClient, queries)
	if err != nil {
		return nil, fmt.Errorf("osv.dev batched request failed: %w", err)
	}
	results := resp.GetResults()
	if len(results) != len(queries) {
		return nil, fmt.Errorf("osv.dev batched response count mismatch: got %d results for %d queries", len(results), len(queries))
	}

	responseMap := make(map[string][]*osvschema.Vulnerability, len(packMap))
	if withVulnerabilityMetadata {
		hydratedByID, err := hydrateVulnerabilities(ctx, osvClient, results)
		if err != nil {
			return nil, fmt.Errorf("hydrating vulnerability with metadata failed: %w", err)
		}
		for i, q := range queries {
			res := results[i]
			purl := q.GetPackage().GetPurl()
			vulns := make([]*osvschema.Vulnerability, 0, len(res.GetVulns()))
			for _, v := range res.GetVulns() {
				if hydrated, ok := hydratedByID[v.GetId()]; ok {
					vulns = append(vulns, hydrated)
				} else {
					vulns = append(vulns, v)
				}
			}
			responseMap[purl] = vulns
		}
	} else {
		for i, q := range queries {
			res := results[i]
			purl := q.GetPackage().GetPurl()
			responseMap[purl] = res.GetVulns()
		}
	}
	return generateDocument(responseMap, docChannel)
}

func hydrateVulnerabilities(ctx context.Context, osvClient *osvdev.OSVClient, results []*api.VulnerabilityList) (map[string]*osvschema.Vulnerability, error) {
	uniqueIDs := make(map[string]struct{})
	for _, res := range results {
		for _, v := range res.GetVulns() {
			if id := v.GetId(); id != "" {
				uniqueIDs[id] = struct{}{}
			}
		}
	}
	if len(uniqueIDs) == 0 {
		return map[string]*osvschema.Vulnerability{}, nil
	}

	hydrated := make(map[string]*osvschema.Vulnerability, len(uniqueIDs))
	var mu sync.Mutex

	g, errGrpCtx := errgroup.WithContext(ctx)
	if limit := osvClient.Config.MaxConcurrentBatchRequests; limit > 0 {
		g.SetLimit(limit)
	}
	for id := range uniqueIDs {
		vulnID := id
		g.Go(func() error {
			if errGrpCtx.Err() != nil {
				return errGrpCtx.Err()
			}
			v, err := osvClient.GetVulnByID(errGrpCtx, vulnID)
			if err != nil {
				return err
			}
			mu.Lock()
			hydrated[vulnID] = v
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return hydrated, nil
}

// generateDocument generated the processor document for ingestion
func generateDocument(responseMap map[string][]*osvschema.Vulnerability, docChannel chan<- *processor.Document) ([]*processor.Document, error) {
	var generatedOSVDocs []*processor.Document
	for purl, vulns := range responseMap {
		currentTime := time.Now()
		payload, err := json.Marshal(createAttestation(purl, vulns, currentTime))
		if err != nil {
			return nil, fmt.Errorf("unable to marshal attestation: %w", err)
		}
		doc := &processor.Document{
			Blob:   payload,
			Type:   processor.DocumentITE6Vul,
			Format: processor.FormatJSON,
			SourceInformation: processor.SourceInformation{
				Collector:   OSVCollector,
				Source:      OSVCollector,
				DocumentRef: events.GetDocRef(payload),
			},
		}
		if docChannel != nil {
			docChannel <- doc
		}
		generatedOSVDocs = append(generatedOSVDocs, doc)
	}
	return generatedOSVDocs, nil
}

// createAttestation generated the in-toto vuln attestation
func createAttestation(purl string, vulns []*osvschema.Vulnerability, currentTime time.Time) *attestation_vuln.VulnerabilityStatement {
	attestation := &attestation_vuln.VulnerabilityStatement{
		Statement: attestationv1.Statement{
			Type:          attestationv1.StatementTypeUri,
			PredicateType: attestation_vuln.PredicateVulnV2,
			Subject: []*attestationv1.ResourceDescriptor{
				{
					Uri: purl,
				},
			},
		},
		Predicate: attestation_vuln.VulnerabilityPredicate{
			Scanner: attestation_vuln.Scanner{
				Uri:     URI,
				Version: VERSION,
			},
			Metadata: attestation_vuln.Metadata{
				ScanStartedOn:  &currentTime,
				ScanFinishedOn: &currentTime,
			},
		},
	}

	for _, vuln := range vulns {
		result := attestation_vuln.Result{
			Id: vuln.GetId(),
		}
		for _, severity := range vuln.GetSeverity() {
			var method string
			switch severity.GetType() {
			case osvschema.Severity_CVSS_V2:
				method = string(generated.VulnerabilityScoreTypeCvssv2)
			case osvschema.Severity_CVSS_V3:
				method = string(generated.VulnerabilityScoreTypeCvssv3)
			case osvschema.Severity_CVSS_V4:
				method = string(generated.VulnerabilityScoreTypeCvssv4)
			default:
				method = severity.GetType().String()
			}
			result.Severity = append(result.Severity, attestation_vuln.Severity{
				Method: method,
				Score:  severity.GetScore(),
			})
		}
		attestation.Predicate.Scanner.Result = append(attestation.Predicate.Scanner.Result, result)
	}
	return attestation
}
