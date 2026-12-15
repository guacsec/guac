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

package cmd

import (
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Khan/genqlient/graphql"
	"github.com/guacsec/guac/pkg/cli"
	"github.com/guacsec/guac/pkg/logging"
	"github.com/guacsec/guac/pkg/reconciler/safetyassertion"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type safetyAssertionOptions struct {
	endpoint   string
	headerFile string
	pageSize   int
	poll       bool
	interval   time.Duration
}

var safetyAssertionsCmd = &cobra.Command{
	Use:   "reconcile-safety-assertions",
	Short: "Resolve safety assertion targets against existing package versions",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		opts, err := validateSafetyAssertionFlags(
			viper.GetString("gql-addr"), viper.GetString("header-file"),
			viper.GetInt("page-size"), viper.GetBool("poll"), viper.GetString("interval"),
		)
		if err != nil {
			return err
		}

		ctx, cancel := signal.NotifyContext(logging.WithLogger(cmd.Context()), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		transport := cli.HTTPHeaderTransport(ctx, opts.headerFile, http.DefaultTransport)
		client := graphql.NewClient(opts.endpoint, &http.Client{Transport: transport, Timeout: time.Minute})
		reconciler, err := safetyassertion.New(client, opts.pageSize)
		if err != nil {
			return err
		}
		return reconciler.Run(ctx, opts.poll, opts.interval)
	},
}

func validateSafetyAssertionFlags(endpoint, headerFile string, pageSize int, poll bool, interval string) (safetyAssertionOptions, error) {
	opts := safetyAssertionOptions{endpoint: endpoint, headerFile: headerFile, pageSize: pageSize, poll: poll}
	if endpoint == "" {
		return opts, fmt.Errorf("gql-addr is required")
	}
	if pageSize <= 0 {
		return opts, fmt.Errorf("page-size must be positive")
	}
	if poll {
		duration, err := time.ParseDuration(interval)
		if err != nil || duration <= 0 {
			return opts, fmt.Errorf("interval must be a positive duration in polling mode")
		}
		opts.interval = duration
	}
	return opts, nil
}

func init() {
	set, err := cli.BuildFlags([]string{"poll", "interval", "page-size"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to setup flag: %v\n", err)
		os.Exit(1)
	}
	safetyAssertionsCmd.Flags().AddFlagSet(set)
	if err := viper.BindPFlags(safetyAssertionsCmd.Flags()); err != nil {
		fmt.Fprintf(os.Stderr, "failed to bind flags: %v\n", err)
		os.Exit(1)
	}
	rootCmd.AddCommand(safetyAssertionsCmd)
}
