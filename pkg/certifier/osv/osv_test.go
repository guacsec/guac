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

package osv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"google.golang.org/protobuf/encoding/protojson"
	"osv.dev/bindings/go/api"

	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	attestation_vuln "github.com/guacsec/guac/pkg/certifier/attestation/vuln"
	"github.com/guacsec/guac/pkg/certifier/components/root_package"
	attestationv1 "github.com/in-toto/attestation/go/v1"

	"github.com/guacsec/guac/internal/testing/dochelper"
	"github.com/guacsec/guac/internal/testing/testdata"
	"github.com/guacsec/guac/pkg/handler/processor"
	"github.com/guacsec/guac/pkg/logging"
	"github.com/guacsec/guac/pkg/metrics"
)

func TestOSVCertifier_CertifyVulns(t *testing.T) {
	ctx := logging.WithLogger(context.Background())

	tests := []struct {
		name          string
		rootComponent interface{}
		want          []*processor.Document
		wantErr       bool
		errMessage    error
	}{{
		name:          "query and generate attestation for OSV",
		rootComponent: []*root_package.PackageNode{&testdata.Text4ShellPackage, &testdata.SecondLevelPackage, &testdata.Log4JPackage, &testdata.RootPackage},
		want: []*processor.Document{
			{
				Blob:   []byte(testdata.Text4ShellVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.SecondLevelVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.Log4JVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.RootVulAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
		},
		wantErr: false,
	}, {
		name:          "bad type",
		rootComponent: map[string]string{},
		wantErr:       true,
		errMessage:    ErrOSVComponenetTypeMismatch,
	}, {
		name:          "ensure intermediate vulnerabilities are reported",
		rootComponent: []*root_package.PackageNode{&testdata.VertxWebCommonPackage, &testdata.VertxAuthCommonPackage, &testdata.VertxBridgeCommonPackage, &testdata.VertxCoreCommonPackage, &testdata.VertxWebPackage},
		want: []*processor.Document{
			{
				Blob:   []byte(testdata.VertxWebCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxAuthCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxBridgeCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxCoreCommonAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
			{
				Blob:   []byte(testdata.VertxWebAttestationV02),
				Type:   processor.DocumentITE6Vul,
				Format: processor.FormatJSON,
				SourceInformation: processor.SourceInformation{
					Collector: INVOC_URI,
					Source:    INVOC_URI,
				},
			},
		},
		wantErr: false,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := NewOSVCertificationParser()
			collectedDocs := []*processor.Document{}
			docChan := make(chan *processor.Document, 1)
			errChan := make(chan error, 1)
			defer close(docChan)
			defer close(errChan)
			go func() {
				errChan <- o.CertifyComponent(ctx, tt.rootComponent, docChan)
			}()
			numCollectors := 1
			certifiersDone := 0
			var err error
			for certifiersDone < numCollectors {
				select {
				case d := <-docChan:
					collectedDocs = append(collectedDocs, d)
				case err = <-errChan:
					if (err != nil) != tt.wantErr {
						t.Errorf("g.RetrieveArtifacts() error = %v, wantErr %v", err, tt.wantErr)
						return
					}
					if err != nil {
						if !errors.Is(err, tt.errMessage) {
							t.Errorf("Certify() errored with message = %v, wanted error message %v", err, tt.errMessage)
						}
						return
					}
					certifiersDone += 1

				}
			}
			// Drain anything left in document channel
			for len(docChan) > 0 {
				d := <-docChan
				collectedDocs = append(collectedDocs, d)
			}
			if err == nil {
				sort.Slice(collectedDocs, func(i, j int) bool {
					uriI, errI := dochelper.ExtractURI(collectedDocs[i].Blob)
					uriJ, errJ := dochelper.ExtractURI(collectedDocs[j].Blob)
					if errI != nil || errJ != nil {
						return false
					}
					return uriI < uriJ
				})
				sort.Slice(tt.want, func(i, j int) bool {
					uriI, errI := dochelper.ExtractURI(tt.want[i].Blob)
					uriJ, errJ := dochelper.ExtractURI(tt.want[j].Blob)
					if errI != nil || errJ != nil {
						return false
					}
					return uriI < uriJ
				})
				if len(collectedDocs) != len(tt.want) {
					t.Errorf("collected docs does not match wanted")
				}
				for i := range collectedDocs {
					result, err := dochelper.DocEqualWithTimestamp(collectedDocs[i], tt.want[i])
					if err != nil {
						t.Error(err)
					}
					if !result {
						t.Errorf("g.RetrieveArtifacts() = %v, want %v", string(collectedDocs[i].Blob), string(tt.want[i].Blob))
					}
				}
			}
		})
	}
}

func Test_createAttestation(t *testing.T) {
	currentTime := time.Now()
	type args struct {
		purl  string
		vulns []*osvschema.Vulnerability
	}
	tests := []struct {
		name string
		args args
		want *attestation_vuln.VulnerabilityStatement
	}{
		{
			name: "default",
			args: args{
				purl: "",
				vulns: []*osvschema.Vulnerability{
					{
						Id: "testId",
					},
				},
			},
			want: &attestation_vuln.VulnerabilityStatement{
				Statement: attestationv1.Statement{
					Type:          attestationv1.StatementTypeUri,
					PredicateType: attestation_vuln.PredicateVulnV2,
					Subject:       []*attestationv1.ResourceDescriptor{{Name: ""}},
				},
				Predicate: attestation_vuln.VulnerabilityPredicate{
					Scanner: attestation_vuln.Scanner{
						Uri:     URI,
						Version: VERSION,
						Result:  []attestation_vuln.Result{{Id: "testId"}},
					},
					Metadata: attestation_vuln.Metadata{
						ScanStartedOn: &currentTime,
					},
				},
			},
		},
		{
			name: "with severity and score",
			args: args{
				purl: "",
				vulns: []*osvschema.Vulnerability{
					{
						Id: "CVE-2024-3094",
						Severity: []*osvschema.Severity{
							{
								Type:  osvschema.Severity_CVSS_V3,
								Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
							},
						},
					},
				},
			},
			want: &attestation_vuln.VulnerabilityStatement{
				Statement: attestationv1.Statement{
					Type:          attestationv1.StatementTypeUri,
					PredicateType: attestation_vuln.PredicateVulnV2,
					Subject:       []*attestationv1.ResourceDescriptor{{Name: ""}},
				},
				Predicate: attestation_vuln.VulnerabilityPredicate{
					Scanner: attestation_vuln.Scanner{
						Uri:     URI,
						Version: VERSION,
						Result: []attestation_vuln.Result{
							{
								Id: "CVE-2024-3094",
								Severity: []attestation_vuln.Severity{
									{
										Method: string(generated.VulnerabilityScoreTypeCvssv3),
										Score:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
									},
								},
							},
						},
					},
					Metadata: attestation_vuln.Metadata{
						ScanStartedOn: &currentTime,
					},
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			currentTime := time.Now()
			got := createAttestation(test.args.purl, test.args.vulns, currentTime)
			if !deepEqualIgnoreTimestamp(got, test.want) {
				t.Errorf("createAttestation() = %v, want %v", got, test.want)
			}
		})
	}
}

func deepEqualIgnoreTimestamp(a, b *attestation_vuln.VulnerabilityStatement) bool {
	// create a copy of a and b, and set the ScannedOn field to nil because the timestamps will be different
	aCopy := a
	bCopy := b
	aCopy.Predicate.Metadata.ScanStartedOn = nil
	bCopy.Predicate.Metadata.ScanStartedOn = nil
	aCopy.Predicate.Metadata.ScanFinishedOn = nil
	bCopy.Predicate.Metadata.ScanFinishedOn = nil

	// use DeepEqual to compare the copies
	return reflect.DeepEqual(aCopy, bCopy)
}

func TestOSVCertifierRateLimiter(t *testing.T) {
	// Set up the logger
	var logBuffer bytes.Buffer
	encoderConfig := zap.NewProductionEncoderConfig()
	core := zapcore.NewCore(
		zapcore.NewJSONEncoder(encoderConfig),
		zapcore.AddSync(&logBuffer),
		zap.DebugLevel,
	)
	logger := zap.New(core).Sugar()

	ctx := context.Background()
	ctx = context.WithValue(ctx, logging.ChildLoggerKey, logger)

	// Set up a mock OSV server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := &api.BatchVulnerabilityList{
			Results: []*api.VulnerabilityList{
				{
					Vulns: []*osvschema.Vulnerability{
						{
							Id: "TestID",
						},
					},
				},
			},
		}
		payload, err := protojson.Marshal(response)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer server.Close()

	oldRateLimit := rateLimit
	rateLimit = 5
	oldRateLimitInterval := rateLimitInterval
	rateLimitInterval = time.Second
	defer func() {
		rateLimit = oldRateLimit
		rateLimitInterval = oldRateLimitInterval
	}()

	cert := NewOSVCertificationParser()

	// Make requests to the mock server
	for i := 0; i < rateLimit+1; i++ {
		req, err := http.NewRequestWithContext(ctx, "POST", server.URL, nil)
		assert.NoError(t, err)

		resp, err := cert.(*osvCertifier).osvHTTPClient.Do(req)
		assert.NoError(t, err)
		_ = resp.Body.Close()
	}

	// Check if the log contains any rate limiting messages
	logOutput := logBuffer.String()

	assert.Contains(t, logOutput, "Rate limit exceeded")
}

// erroringTransport always fails the request, simulating an OSV query
// failure without depending on the network.
type erroringTransport struct{}

func (erroringTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("boom")
}

func TestOSVCertifier_RecordsErrorMetric(t *testing.T) {
	ctx := logging.WithLogger(context.Background())
	ctx = metrics.WithMetrics(ctx, "osv_test")
	collector := metrics.FromContext(ctx, "osv_test")

	counter, err := collector.RegisterCounter(ctx, OSVQueryErrorsCounter)
	assert.NoError(t, err)

	cert := &osvCertifier{
		osvHTTPClient: &http.Client{Transport: erroringTransport{}},
		Metrics:       collector,
	}

	docChan := make(chan *processor.Document, 1)
	err = cert.CertifyComponent(ctx, []*root_package.PackageNode{&testdata.Log4JPackage}, docChan)
	assert.Error(t, err)

	counterVec, ok := counter.(prometheus.Collector)
	assert.True(t, ok, "counter should implement prometheus.Collector")
	assert.NoError(t, testutil.CollectAndCompare(counterVec, strings.NewReader(`
		# HELP guac_osv_test_osv_query_errors Counter for osv_test_osv_query_errors
		# TYPE guac_osv_test_osv_query_errors counter
		guac_osv_test_osv_query_errors 1
	`)))
}

func withMockOSVBaseURL(t *testing.T, url string) {
	t.Helper()
	prev := osvBaseURL
	osvBaseURL = url
	t.Cleanup(func() {
		osvBaseURL = prev
	})
}

func parseAttestationsByPURL(t *testing.T, docs []*processor.Document) map[string]*attestation_vuln.VulnerabilityStatement {
	t.Helper()
	out := make(map[string]*attestation_vuln.VulnerabilityStatement, len(docs))
	for _, doc := range docs {
		var stmt attestation_vuln.VulnerabilityStatement
		require.NoError(t, json.Unmarshal(doc.Blob, &stmt))
		require.Len(t, stmt.Subject, 1)
		out[stmt.Subject[0].Uri] = &stmt
	}
	return out
}

func vulnIDsFromStatement(stmt *attestation_vuln.VulnerabilityStatement) []string {
	ids := make([]string, 0, len(stmt.Predicate.Scanner.Result))
	for _, r := range stmt.Predicate.Scanner.Result {
		ids = append(ids, r.Id)
	}
	return ids
}

func TestEvaluateOSVResponse_Pagination(t *testing.T) {
	const (
		purlMultiPage  = "pkg:deb/debian/curl@7.52.1-5%2Bdeb9u8?arch=amd64"
		purlSingle     = "pkg:golang/example.com/single@v1.0.0"
		purlEmptyFirst = "pkg:golang/example.com/delayed@v2.0.0"
	)

	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/querybatch" {
			http.NotFound(w, r)
			return
		}
		batchCalls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req api.BatchQuery
		if err := protojson.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		resp := &api.BatchVulnerabilityList{
			Results: make([]*api.VulnerabilityList, 0, len(req.GetQueries())),
		}
		for _, q := range req.GetQueries() {
			purl := q.GetPackage().GetPurl()
			token := q.GetPageToken()
			switch {
			case purl == purlMultiPage && token == "":
				resp.Results = append(resp.Results, &api.VulnerabilityList{
					Vulns:         []*osvschema.Vulnerability{{Id: "OSV-1"}, {Id: "OSV-2"}},
					NextPageToken: "curl-page-2",
				})
			case purl == purlMultiPage && token == "curl-page-2":
				resp.Results = append(resp.Results, &api.VulnerabilityList{
					Vulns:         []*osvschema.Vulnerability{{Id: "OSV-3"}},
					NextPageToken: "curl-page-3",
				})
			case purl == purlMultiPage && token == "curl-page-3":
				resp.Results = append(resp.Results, &api.VulnerabilityList{
					Vulns: []*osvschema.Vulnerability{{Id: "OSV-4"}},
				})
			case purl == purlSingle && token == "":
				resp.Results = append(resp.Results, &api.VulnerabilityList{
					Vulns: []*osvschema.Vulnerability{{Id: "OSV-SINGLE"}},
				})
			case purl == purlEmptyFirst && token == "":
				resp.Results = append(resp.Results, &api.VulnerabilityList{
					NextPageToken: "delayed-page-2",
				})
			case purl == purlEmptyFirst && token == "delayed-page-2":
				resp.Results = append(resp.Results, &api.VulnerabilityList{
					Vulns: []*osvschema.Vulnerability{{Id: "OSV-DELAYED-1"}, {Id: "OSV-DELAYED-2"}},
				})
			default:
				http.Error(w, "unexpected query purl="+purl+" token="+token, http.StatusBadRequest)
				return
			}
		}

		payload, err := protojson.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	withMockOSVBaseURL(t, server.URL)

	purls := []string{purlMultiPage, purlSingle, purlEmptyFirst}
	docs, err := EvaluateOSVResponse(context.Background(), server.Client(), purls, nil, false)
	require.NoError(t, err)
	require.Len(t, docs, 3)
	assert.Equal(t, int32(3), batchCalls.Load(), "expected 3 batch requests across 3 pages")

	byPURL := parseAttestationsByPURL(t, docs)
	assert.Equal(t, []string{"OSV-1", "OSV-2", "OSV-3", "OSV-4"}, vulnIDsFromStatement(byPURL[purlMultiPage]))
	assert.Equal(t, []string{"OSV-SINGLE"}, vulnIDsFromStatement(byPURL[purlSingle]))
	assert.Equal(t, []string{"OSV-DELAYED-1", "OSV-DELAYED-2"}, vulnIDsFromStatement(byPURL[purlEmptyFirst]))
}

func TestEvaluateOSVResponse_PaginationWithMetadata(t *testing.T) {
	const (
		purlA = "pkg:deb/debian/curl@7.52.1-5%2Bdeb9u8?arch=amd64"
		purlB = "pkg:deb/debian/curl@7.52.1-5%2Bdeb9u8?arch=arm64"
	)

	var hydrateCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var req api.BatchQuery
			if err := protojson.Unmarshal(body, &req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resp := &api.BatchVulnerabilityList{
				Results: make([]*api.VulnerabilityList, 0, len(req.GetQueries())),
			}
			for _, q := range req.GetQueries() {
				if q.GetPageToken() == "" {
					resp.Results = append(resp.Results, &api.VulnerabilityList{
						Vulns:         []*osvschema.Vulnerability{{Id: "CVE-2024-0001"}},
						NextPageToken: "next",
					})
				} else {
					resp.Results = append(resp.Results, &api.VulnerabilityList{
						Vulns: []*osvschema.Vulnerability{{Id: "CVE-2024-0002"}},
					})
				}
			}
			payload, err := protojson.Marshal(resp)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(payload)

		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			hydrateCalls.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			vuln := &osvschema.Vulnerability{
				Id: id,
				Severity: []*osvschema.Severity{
					{
						Type:  osvschema.Severity_CVSS_V3,
						Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					},
				},
			}
			payload, err := protojson.Marshal(vuln)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(payload)

		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	withMockOSVBaseURL(t, server.URL)

	docs, err := EvaluateOSVResponse(context.Background(), server.Client(), []string{purlA, purlB}, nil, true)
	require.NoError(t, err)
	require.Len(t, docs, 2)
	// Two PURLs share the same 2 vulnerability IDs across 2 pages; each unique ID should be hydrated once.
	assert.Equal(t, int32(2), hydrateCalls.Load())

	byPURL := parseAttestationsByPURL(t, docs)
	for _, purl := range []string{purlA, purlB} {
		stmt := byPURL[purl]
		require.NotNil(t, stmt)
		assert.Equal(t, []string{"CVE-2024-0001", "CVE-2024-0002"}, vulnIDsFromStatement(stmt))
		for _, res := range stmt.Predicate.Scanner.Result {
			require.Len(t, res.Severity, 1)
			assert.Equal(t, string(generated.VulnerabilityScoreTypeCvssv3), res.Severity[0].Method)
			assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", res.Severity[0].Score)
		}
	}
}

func TestEvaluateOSVResponse_PaginationError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req api.BatchQuery
		if err := protojson.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.GetQueries()[0].GetPageToken() != "" {
			http.Error(w, "invalid page token", http.StatusBadRequest)
			return
		}
		resp := &api.BatchVulnerabilityList{
			Results: []*api.VulnerabilityList{
				{
					Vulns:         []*osvschema.Vulnerability{{Id: "OSV-PARTIAL"}},
					NextPageToken: "broken-token",
				},
			},
		}
		payload, err := protojson.Marshal(resp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	withMockOSVBaseURL(t, server.URL)

	docs, err := EvaluateOSVResponse(context.Background(), server.Client(), []string{"pkg:golang/example.com/foo@v1.0.0"}, nil, false)
	require.Error(t, err)
	assert.Nil(t, docs)
	assert.Contains(t, err.Error(), "osv.dev batched request failed")
}

func TestEvaluateOSVResponse_SkipsGuacPurls(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer server.Close()
	withMockOSVBaseURL(t, server.URL)

	docs, err := EvaluateOSVResponse(context.Background(), server.Client(), []string{"pkg:guac/pkg/example@1.0.0"}, nil, false)
	require.NoError(t, err)
	assert.Empty(t, docs)
	assert.Equal(t, int32(0), calls.Load())
}
