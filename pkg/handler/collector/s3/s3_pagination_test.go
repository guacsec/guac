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

package s3

import (
	"context"
	"fmt"
	"testing"

	"github.com/guacsec/guac/pkg/handler/collector/s3/bucket"
	"github.com/guacsec/guac/pkg/handler/processor"
)

type paginatedBucket struct {
	firstPage []string
	listCalls int
}

func (b *paginatedBucket) ListFiles(_ context.Context, _, _ string, token *string, _ int32) ([]string, *string, error) {
	b.listCalls++
	if token == nil {
		next := "next-page"
		return b.firstPage, &next, nil
	}
	if *token != "next-page" {
		return nil, nil, fmt.Errorf("unexpected continuation token: %q", *token)
	}
	return []string{"after-page"}, nil, nil
}

func (b *paginatedBucket) DownloadFile(_ context.Context, _, item string) ([]byte, error) {
	return []byte(item), nil
}

func (b *paginatedBucket) GetEncoding(context.Context, string, string) (string, error) {
	return "", nil
}

type paginatedBucketBuilder struct {
	bucket bucket.Bucket
}

func (b paginatedBucketBuilder) GetDownloader(string, string) bucket.Bucket {
	return b.bucket
}

func TestRetrieveContinuesWhenPageHasNextToken(t *testing.T) {
	for _, tc := range []struct {
		name      string
		firstPage []string
		want      []string
	}{
		{"short page", []string{"before-page"}, []string{"before-page", "after-page"}},
		{"empty filtered page", nil, []string{"after-page"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &paginatedBucket{firstPage: tc.firstPage}
			collector := NewS3Collector(S3CollectorConfig{
				S3Bucket:      "test-bucket",
				BucketBuilder: paginatedBucketBuilder{bucket: b},
			})
			docs := make(chan *processor.Document, len(tc.want))
			if err := collector.RetrieveArtifacts(context.Background(), docs); err != nil {
				t.Fatalf("retrieve artifacts: %v", err)
			}
			if b.listCalls != 2 {
				t.Fatalf("list calls = %d, want 2", b.listCalls)
			}
			if len(docs) != len(tc.want) {
				t.Fatalf("documents = %d, want %d", len(docs), len(tc.want))
			}
			for _, want := range tc.want {
				if got := (<-docs).SourceInformation.Source; got != want {
					t.Errorf("source = %q, want %q", got, want)
				}
			}
		})
	}
}
