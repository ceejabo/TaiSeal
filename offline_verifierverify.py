[1mdiff --git a/.github/workflows/offline-verifier.yml b/.github/workflows/offline-verifier.yml[m
[1mindex ea5b106..b67f4f9 100644[m
[1m--- a/.github/workflows/offline-verifier.yml[m
[1m+++ b/.github/workflows/offline-verifier.yml[m
[36m@@ -1,4 +1,4 @@[m
[31m-name: orthogonal-gate[m
[32m+[m[32mname: offline-verifier[m
 [m
 on:[m
   push:[m
[36m@@ -14,27 +14,27 @@[m [mjobs:[m
         with:[m
           python-version: "3.13"[m
       - name: Check valid receipt log[m
[31m-        run: python examples/orthogonal_gate/verify.py examples/orthogonal_gate/fixtures/valid_run.jsonl[m
[32m+[m[32m        run: python examples/offline_verifier/verify.py examples/offline_verifier/fixtures/valid_run.jsonl[m
       - name: Check negative tamper fixtures reject[m
         run: |[m
           for f in \[m
[31m-            examples/orthogonal_gate/fixtures/tamper_replay.jsonl \[m
[31m-            examples/orthogonal_gate/fixtures/tamper_bad_seq.jsonl \[m
[31m-            examples/orthogonal_gate/fixtures/tamper_input_hash.jsonl \[m
[31m-            examples/orthogonal_gate/fixtures/tamper_post_abort_exit.jsonl[m
[32m+[m[32m            examples/offline_verifier/fixtures/tamper_replay.jsonl \[m
[32m+[m[32m            examples/offline_verifier/fixtures/tamper_bad_seq.jsonl \[m
[32m+[m[32m            examples/offline_verifier/fixtures/tamper_input_hash.jsonl \[m
[32m+[m[32m            examples/offline_verifier/fixtures/tamper_post_abort_exit.jsonl[m
           do[m
             set +e[m
[31m-            python examples/orthogonal_gate/verify.py "$f"[m
[32m+[m[32m            python examples/offline_verifier/verify.py "$f"[m
             rc=$?[m
             set -e[m
             test "$rc" -ne 0[m
           done[m
       - name: Check checkpoint continuation (valid)[m
[31m-        run: python examples/orthogonal_gate/checkpoint.py verify --checkpoint examples/orthogonal_gate/fixtures/forks/checkpoint.json --log examples/orthogonal_gate/fixtures/forks/valid_continuation.jsonl[m
[32m+[m[32m        run: python examples/offline_verifier/checkpoint.py verify --checkpoint examples/offline_verifier/fixtures/forks/checkpoint.json --log examples/offline_verifier/fixtures/forks/valid_continuation.jsonl[m
       - name: Check checkpoint fork rejection (tamper)[m
         run: |[m
           set +e[m
[31m-          python examples/orthogonal_gate/checkpoint.py verify --checkpoint examples/orthogonal_gate/fixtures/forks/checkpoint.json --log examples/orthogonal_gate/fixtures/forks/tamper_forked_history.jsonl[m
[32m+[m[32m          python examples/offline_verifier/checkpoint.py verify --checkpoint examples/offline_verifier/fixtures/forks/checkpoint.json --log examples/offline_verifier/fixtures/forks/tamper_forked_history.jsonl[m
           rc=$?[m
           set -e[m
           test "$rc" -eq 2[m
\ No newline at end of file[m
[1mdiff --git a/examples/offline_verifier/verify.py b/examples/offline_verifier/verify.py[m
[1mindex 85c82ca..aacc267 100644[m
[1m--- a/examples/offline_verifier/verify.py[m
[1m+++ b/examples/offline_verifier/verify.py[m
[36m@@ -9,7 +9,7 @@[m [mfrom pathlib import Path[m
 from typing import Any[m
 [m
 GENESIS_PREV_HASH = "0" * 64[m
[31m-DEFAULT_SECRET = b"orthogonal-gate-dev-key-v1"[m
[32m+[m[32mDEFAULT_SECRET = b"offline-verifier-dev-key-v1"[m
 [m
 REQUIRED_FIELDS = ([m
     "seq",[m
