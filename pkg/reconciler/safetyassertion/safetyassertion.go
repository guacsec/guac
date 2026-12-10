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

// Package safetyassertion reconciles externally authored safety assertions with
// existing package versions through GUAC's GraphQL API.
package safetyassertion

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Khan/genqlient/graphql"
	"github.com/guacsec/guac/pkg/assembler/clients/generated"
	"github.com/guacsec/guac/pkg/logging"
)

type Reconciler struct {
	client   graphql.Client
	pageSize int
}

func New(client graphql.Client, pageSize int) (*Reconciler, error) {
	if client == nil || pageSize <= 0 {
		return nil, fmt.Errorf("a GraphQL client and positive page size are required")
	}
	return &Reconciler{client: client, pageSize: pageSize}, nil
}

// RunOnce re-evaluates every assertion, including previous matches, and reports
// individual reconciliation failures after processing all available pages.
func (r *Reconciler) RunOnce(ctx context.Context) error {
	var after *string
	var failures []error
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		response, err := generated.SafetyAssertionCandidates(ctx, r.client, after, &r.pageSize)
		if err != nil {
			return errors.Join(append(failures, fmt.Errorf("query safety assertion candidates: %w", err))...)
		}
		connection := response.SafetyAssertionList
		if connection == nil {
			return errors.Join(append(failures, errors.New("safety assertion candidate connection is missing"))...)
		}
		for _, edge := range connection.Edges {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(failures, err)...)
			}
			id := edge.Node.Id
			if _, err := generated.ReconcileSafetyAssertion(ctx, r.client, id); err != nil {
				failures = append(failures, fmt.Errorf("reconcile safety assertion %s: %w", id, err))
			}
		}
		if !connection.PageInfo.HasNextPage {
			return errors.Join(failures...)
		}
		next := connection.PageInfo.EndCursor
		if next == nil || *next == "" || (after != nil && *next == *after) {
			return errors.Join(append(failures, errors.New("safety assertion pagination did not advance"))...)
		}
		after = next
	}
}

// Run reconciles immediately, then retries on subsequent ticks in polling mode.
func (r *Reconciler) Run(ctx context.Context, poll bool, interval time.Duration) error {
	if !poll {
		return r.RunOnce(ctx)
	}
	if interval <= 0 {
		return fmt.Errorf("polling requires a positive interval")
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	log := logging.FromContext(ctx)
	for {
		err := r.RunOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			log.Errorw("Safety assertion reconciliation failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
