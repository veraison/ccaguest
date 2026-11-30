#!/bin/bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0

set -o pipefail
set -eu

diag2cbor.rb ta_result.diag > ta_result.cbor
diag2cbor.rb rv_result.diag > rv_result.cbor
diag2cbor.rb rrv_result.diag > rrv_result.cbor