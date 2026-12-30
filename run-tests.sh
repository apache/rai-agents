#!/bin/sh
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# Runs every test that needs no model, no network and no Governor.
# Needs httpx. With uv: uv run --no-project --with-requirements requirements-test.txt sh run-tests.sh
# magpie's tests also need a Governor checkout: see magpie/README.md.
cd "$(dirname "$0")" || exit 1
export PYTHONDONTWRITEBYTECODE=1
PYTHON=${PYTHON:-python3}
if ! "$PYTHON" -c "import httpx" 2>/dev/null; then
  echo "These tests need httpx. With uv (https://docs.astral.sh/uv/):"
  echo "  uv run --no-project --with-requirements requirements-test.txt sh run-tests.sh"
  echo "Or install requirements-test.txt with pip, and set PYTHON to the Python that has it."
  exit 1
fi
case $PYTHON in */*) PYTHON=$(cd "$(dirname "$PYTHON")" && pwd)/$(basename "$PYTHON") ;; esac
failed=0
for t in ASVS/tests/test_*.py allowlist-review/tests/test_*.py gha-review/agents/tests/test_*.py; do
  if out=$(cd "$(dirname "$t")" && "$PYTHON" "$(basename "$t")" 2>&1); then
    echo "ok    $t"
  else
    echo "FAIL  $t"; echo "$out" | tail -15; failed=1
  fi
done
exit $failed
