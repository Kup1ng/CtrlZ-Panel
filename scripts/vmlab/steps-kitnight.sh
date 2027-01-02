#!/usr/bin/env bash
# The scenario `kitnight` (branch tmp-kitnight, never merged). The whole night of the bundle 7 kit on real machines: `b7-node.sh run 2`,
# the baseline step of node2, `run 1`, the baseline step of node1, all run from the runner over ssh as the night runs them.
# It must end in NODE_B7_ACCEPTED twice and BASELINE_NODE_OK for both nodes.
# What is a stand-in, and what is real, is named at the head of kitnightlib.sh. internal/vmlab/kitnight_judge_test.go judges.
# shellcheck disable=SC2034

. "$(dirname "${BASH_SOURCE[0]}")/kitnightlib.sh"
# The old panel and its nodes (step_old_panel, step_old_nodes).
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"

SC_NODES="node1 node2"
SC_FREE=1
# The old panel with its ClickHouse, and the kit's 3000 MB of free memory that the baseline asks of it.
MEM[panel]=7168
DISK[panel]=50G

scenario_kitnight() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_old_panel
  run_step install-nodes crit step_old_nodes
  run_step features crit step_kn_features
  run_step xray crit step_kn_xray
  run_step prepare crit step_kn_prepare
  run_step live-node2 crit step_kn_live_node2
  run_step kit crit step_kn_kit
  run_step last-night crit step_kn_last_night
  run_step night-prep crit step_kn_night_prep
  run_step night-run2 soft step_kn_run2
  run_step night-base2 soft step_kn_base2
  run_step night-run1 soft step_kn_run1
  run_step night-base1 soft step_kn_base1
  run_step canary-end soft step_canary_end
}
