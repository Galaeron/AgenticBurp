package com.harness.llm.model;

import com.google.gson.JsonObject;

import java.util.List;
import java.util.Map;

/**
 * The replies of the unsafe-mode agent routes (/unsafe-agent/runs...). The
 * server sends them as plain objects with no schema in api/openapi.json, so
 * they are kept apart from AnalysisModels (whose classes ApiContractDriftTest
 * maps to schemas); the request bodies are in AnalysisModels. Unknown keys are
 * ignored; a value of the wrong JSON type fails the parse (HarnessClient
 * reports a malformed reply).
 */
public final class UnsafeAgentModels {

    private UnsafeAgentModels() {}

    /** The run view: start, status, pause, resume and cancel all answer with it. */
    public static class RunView {
        public String run_id;
        public String status;          // running | paused | done | cancelling | cancelled | refused | error
        public String target;
        public String mode;
        public String model;
        public Boolean unsafe_mode;
        public List<String> agent_run_ids;
        public String phase;
        // {"turns": [used, cap], "tokens": [..], "sends": [..], "seconds": [..], "wrap_up": bool}
        public JsonObject budgets;
        public Pause pause;
        public String pause_file;
        // Lead count by tier: "confirmed", "unsafe-reproduced", "lead" (others shown verbatim).
        public Map<String, Integer> leads_by_tier;
        public int pending_approvals;
        public String stop_reason;
        public String error;
        public Double started_at;
        public Double finished_at;
    }

    public static class Pause {
        public String cause;
        public String detail;
    }

    /** One confirmation the run waits on (the request, as the gate summarises it). A lead proof's
     * replay (agent "harness:proof") also carries the lead, the first write's method and URL, and
     * the most writing sends the replay may make; any of them may be missing. */
    public static class PendingApproval {
        public int request_id;
        public String agent;
        public String tool;
        public String summary;
        /** Everything a yes lets out, one line of the server's own per line. */
        public String detail;
        public String lead_id;
        public String method;
        public String url;
        public Integer sends;
    }

    /** GET /unsafe-agent/runs/{id}/approvals. */
    public static class ApprovalsReply {
        public String run_id;
        public List<PendingApproval> pending;
    }

    /** POST /unsafe-agent/runs/{id}/approvals/{request_id}: the actor is the server's (from auth). */
    public static class AnswerReply {
        public String run_id;
        public int request_id;
        public boolean approved;
        public String actor;
    }

    /** POST /unsafe-agent/runs/{id}/steer. */
    public static class SteerReply {
        public String run_id;
        public int pending_notes;
    }
}
