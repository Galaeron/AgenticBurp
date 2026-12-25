package com.harness.llm.model;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The wire classes in {@link AnalysisModels} are checked
 * against the API contract the Python server produces, committed as
 * api/openapi.json (python -m harness.api_contract writes it from create_app();
 * harness/test_api_contract.py fails when it is stale).
 *
 * Every public field of a wire class must be a property of its schema, of a
 * compatible JSON type: a field the server does not have is read as a silent
 * default. Every class the extension sends must also carry each property the
 * schema requires. A new wire class must be mapped here.
 */
class ApiContractDriftTest {

    /** Wire class -> its schema in components.schemas. */
    static final Map<Class<?>, String> SCHEMA_OF = new LinkedHashMap<>();
    static {
        SCHEMA_OF.put(AnalysisModels.HttpExchange.class, "HttpExchange");
        SCHEMA_OF.put(AnalysisModels.AnalysisRequest.class, "AnalysisRequest");
        SCHEMA_OF.put(AnalysisModels.Finding.class, "Finding");
        SCHEMA_OF.put(AnalysisModels.AgentReport.class, "AgentReport");
        SCHEMA_OF.put(AnalysisModels.TestPlan.class, "TestPlan");
        SCHEMA_OF.put(AnalysisModels.ValidationSubmission.class, "PlaneValidationSubmission");
        SCHEMA_OF.put(AnalysisModels.AnalysisResponse.class, "AnalysisResponse");
        SCHEMA_OF.put(AnalysisModels.AnalysisReview.class, "AnalysisReview");
        SCHEMA_OF.put(AnalysisModels.UrlEstimateItem.class, "UrlEstimateItem");
        SCHEMA_OF.put(AnalysisModels.EstimateRequest.class, "EstimateRequest");
        SCHEMA_OF.put(AnalysisModels.EstimateResponse.class, "EstimateResponse");
        SCHEMA_OF.put(AnalysisModels.PrioritizeRequestItem.class, "PrioritizeRequestItem");
        SCHEMA_OF.put(AnalysisModels.PrioritizeRequest.class, "PrioritizeRequest");
        SCHEMA_OF.put(AnalysisModels.PrioritizeResultItem.class, "PrioritizeResultItem");
        SCHEMA_OF.put(AnalysisModels.PrioritizeResponse.class, "PrioritizeResponse");
        SCHEMA_OF.put(AnalysisModels.EffortStatus.class, "EffortStatus");
        SCHEMA_OF.put(AnalysisModels.IdentityInfo.class, "IdentityInfo");
        SCHEMA_OF.put(AnalysisModels.SessionInfo.class, "SessionInfo");
        SCHEMA_OF.put(AnalysisModels.ModelsInfo.class, "ModelsInfo");
        SCHEMA_OF.put(AnalysisModels.SelectModelRequest.class, "SelectModelRequest");
        SCHEMA_OF.put(AnalysisModels.ActivityEvent.class, "ActivityEvent");
        SCHEMA_OF.put(AnalysisModels.ActivitySnapshot.class, "ActivitySnapshot");
        SCHEMA_OF.put(AnalysisModels.ToolRec.class, "ToolRecommendation");
        SCHEMA_OF.put(AnalysisModels.ObservationSubmission.class, "PlaneObservationSubmission");
        SCHEMA_OF.put(AnalysisModels.CspClickjackingObservation.class, "CspClickjackingObservation");
        SCHEMA_OF.put(AnalysisModels.InfoDisclosureObservation.class, "InfoDisclosureObservation");
        SCHEMA_OF.put(AnalysisModels.CryptoTransportObservation.class, "CryptoTransportObservation");
        SCHEMA_OF.put(AnalysisModels.WebCachePoisoningObservation.class, "WebCachePoisoningObservation");
        SCHEMA_OF.put(AnalysisModels.HeaderInjectionObservation.class, "HeaderInjectionObservation");
        SCHEMA_OF.put(AnalysisModels.OpenRedirectObservation.class, "OpenRedirectObservation");
        SCHEMA_OF.put(AnalysisModels.CsrfObservation.class, "CsrfObservation");
        SCHEMA_OF.put(AnalysisModels.CsrfReadBackObservation.class, "CsrfReadBackObservation");
        SCHEMA_OF.put(AnalysisModels.SstiObservation.class, "SstiObservation");
        SCHEMA_OF.put(AnalysisModels.SstiProbeObservation.class, "SstiProbeObservation");
        SCHEMA_OF.put(AnalysisModels.NoSqlObservation.class, "NoSqlObservation");
        SCHEMA_OF.put(AnalysisModels.CommandInjectionObservation.class, "CommandInjectionObservation");
        SCHEMA_OF.put(AnalysisModels.CommandInjectionProbeObservation.class, "CommandInjectionProbeObservation");
        SCHEMA_OF.put(AnalysisModels.CorsObservation.class, "CorsObservation");
        SCHEMA_OF.put(AnalysisModels.JwtObservation.class, "JwtObservation");
        SCHEMA_OF.put(AnalysisModels.JwtSendObservation.class, "JwtSendObservation");
        SCHEMA_OF.put(AnalysisModels.XssObservation.class, "XssObservation");
        SCHEMA_OF.put(AnalysisModels.XssProbeObservation.class, "XssProbeObservation");
        SCHEMA_OF.put(AnalysisModels.RateLimitObservation.class, "RateLimitObservation");
        SCHEMA_OF.put(AnalysisModels.RateLimitSendObservation.class, "RateLimitSendObservation");
        SCHEMA_OF.put(AnalysisModels.WebsocketObservation.class, "WebsocketObservation");
        SCHEMA_OF.put(AnalysisModels.MassAssignmentObservation.class, "MassAssignmentObservation");
        SCHEMA_OF.put(AnalysisModels.MassAssignmentSendObservation.class, "MassAssignmentSendObservation");
        SCHEMA_OF.put(AnalysisModels.RaceObservation.class, "RaceObservation");
        SCHEMA_OF.put(AnalysisModels.RaceAttemptObservation.class, "RaceAttemptObservation");
        SCHEMA_OF.put(AnalysisModels.FileUploadObservation.class, "FileUploadObservation");
        SCHEMA_OF.put(AnalysisModels.DeserializationObservation.class, "DeserializationObservation");
        SCHEMA_OF.put(AnalysisModels.OAuthObservation.class, "OAuthObservation");
        SCHEMA_OF.put(AnalysisModels.SmugglingObservation.class, "SmugglingObservation");
        SCHEMA_OF.put(AnalysisModels.SqlInjectionObservation.class, "SqlInjectionObservation");
        SCHEMA_OF.put(AnalysisModels.SqlProbeObservation.class, "SqlProbeObservation");
        SCHEMA_OF.put(AnalysisModels.WorkflowReplayObservation.class, "WorkflowReplayObservation");
        SCHEMA_OF.put(AnalysisModels.IdentityCompareObservation.class, "IdentityCompareObservation");
        SCHEMA_OF.put(AnalysisModels.PoolProbeObservation.class, "PoolProbeObservation");
        SCHEMA_OF.put(AnalysisModels.SessionFixationObservation.class, "SessionFixationObservation");
        SCHEMA_OF.put(AnalysisModels.LogoutInvalidationObservation.class, "LogoutInvalidationObservation");
        SCHEMA_OF.put(AnalysisModels.CollaboratorObservation.class, "CollaboratorObservation");
        SCHEMA_OF.put(AnalysisModels.OobPayloadObservation.class, "OobPayloadObservation");
        SCHEMA_OF.put(AnalysisModels.OobInteractionObservation.class, "OobInteractionObservation");
        SCHEMA_OF.put(AnalysisModels.SubdomainTakeoverObservation.class, "SubdomainTakeoverObservation");
        SCHEMA_OF.put(AnalysisModels.ObservationVerdict.class, "ObservationVerdict");
        SCHEMA_OF.put(AnalysisModels.UnsafeAgentStartRequest.class, "UnsafeAgentStartRequest");
        SCHEMA_OF.put(AnalysisModels.UnsafeAgentAnswer.class, "UnsafeAgentAnswer");
        SCHEMA_OF.put(AnalysisModels.UnsafeAgentSteer.class, "UnsafeAgentSteer");
    }

    /** The classes the extension serializes and sends to the server. */
    static final Set<Class<?>> SENT = Set.of(
            AnalysisModels.HttpExchange.class, AnalysisModels.AnalysisRequest.class,
            AnalysisModels.ValidationSubmission.class, AnalysisModels.UrlEstimateItem.class,
            AnalysisModels.EstimateRequest.class, AnalysisModels.PrioritizeRequestItem.class,
            AnalysisModels.PrioritizeRequest.class, AnalysisModels.SelectModelRequest.class,
            AnalysisModels.ObservationSubmission.class, AnalysisModels.CspClickjackingObservation.class,
            AnalysisModels.InfoDisclosureObservation.class, AnalysisModels.CryptoTransportObservation.class,
            AnalysisModels.WebCachePoisoningObservation.class, AnalysisModels.HeaderInjectionObservation.class,
            AnalysisModels.OpenRedirectObservation.class, AnalysisModels.CsrfObservation.class,
            AnalysisModels.CsrfReadBackObservation.class, AnalysisModels.SstiObservation.class,
            AnalysisModels.SstiProbeObservation.class, AnalysisModels.NoSqlObservation.class,
            AnalysisModels.CommandInjectionObservation.class, AnalysisModels.CommandInjectionProbeObservation.class,
            AnalysisModels.CorsObservation.class, AnalysisModels.JwtObservation.class, AnalysisModels.JwtSendObservation.class,
            AnalysisModels.XssObservation.class, AnalysisModels.XssProbeObservation.class,
            AnalysisModels.RateLimitObservation.class, AnalysisModels.RateLimitSendObservation.class,
            AnalysisModels.WebsocketObservation.class, AnalysisModels.MassAssignmentObservation.class,
            AnalysisModels.MassAssignmentSendObservation.class, AnalysisModels.RaceObservation.class,
            AnalysisModels.RaceAttemptObservation.class, AnalysisModels.FileUploadObservation.class,
            AnalysisModels.DeserializationObservation.class, AnalysisModels.OAuthObservation.class,
            AnalysisModels.SmugglingObservation.class,
            AnalysisModels.SqlInjectionObservation.class, AnalysisModels.SqlProbeObservation.class,
            AnalysisModels.WorkflowReplayObservation.class,
            AnalysisModels.IdentityCompareObservation.class, AnalysisModels.PoolProbeObservation.class, AnalysisModels.SessionFixationObservation.class, AnalysisModels.LogoutInvalidationObservation.class, AnalysisModels.CollaboratorObservation.class, AnalysisModels.OobPayloadObservation.class, AnalysisModels.OobInteractionObservation.class, AnalysisModels.SubdomainTakeoverObservation.class,
            AnalysisModels.UnsafeAgentStartRequest.class, AnalysisModels.UnsafeAgentAnswer.class,
            AnalysisModels.UnsafeAgentSteer.class);

    /** Wire classes with no schema: ErrorBody reads the {"error": ...} body of a 500. */
    static final Set<Class<?>> NOT_IN_CONTRACT = Set.of(AnalysisModels.ErrorBody.class);

    static JsonObject schemas() throws IOException {
        String override = System.getProperty("harness.contract");
        Path path = override != null ? Path.of(override) : Path.of("..", "api", "openapi.json");
        if (!Files.exists(path)) path = Path.of("api", "openapi.json");
        assertTrue(Files.exists(path), "committed API contract not found: " + path.toAbsolutePath());
        JsonObject doc = JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8)).getAsJsonObject();
        return doc.getAsJsonObject("components").getAsJsonObject("schemas");
    }

    @Test
    void everyWireClassIsMapped() {
        List<String> unmapped = new ArrayList<>();
        for (Class<?> c : AnalysisModels.class.getDeclaredClasses()) {
            if (Modifier.isPublic(c.getModifiers()) && !SCHEMA_OF.containsKey(c) && !NOT_IN_CONTRACT.contains(c)) {
                unmapped.add(c.getSimpleName());
            }
        }
        assertEquals(List.of(), unmapped, "map each new wire class to its schema in SCHEMA_OF");
    }

    @Test
    void wireClassesMatchTheCommittedContract() throws IOException {
        JsonObject schemas = schemas();
        List<String> problems = new ArrayList<>();
        for (Map.Entry<Class<?>, String> e : SCHEMA_OF.entrySet()) {
            problems.addAll(problems(e.getKey(), e.getValue(), SENT.contains(e.getKey()), schemas));
        }
        assertEquals(List.of(), problems,
                "AnalysisModels drifted from api/openapi.json (python -m harness.api_contract)");
    }

    static JsonObject paths() throws IOException {
        String override = System.getProperty("harness.contract");
        Path path = override != null ? Path.of(override) : Path.of("..", "api", "openapi.json");
        if (!Files.exists(path)) path = Path.of("api", "openapi.json");
        return JsonParser.parseString(Files.readString(path, StandardCharsets.UTF_8)).getAsJsonObject()
                .getAsJsonObject("paths");
    }

    /** Each unsafe-agent route HarnessClient calls is in the contract with that method. */
    @Test
    void unsafeAgentRoutesAreInTheContract() throws IOException {
        JsonObject paths = paths();
        List<String> missing = new ArrayList<>();
        for (String route : com.harness.llm.HarnessClient.UNSAFE_AGENT_ROUTES) {
            String[] parts = route.split(" ", 2);
            if (!paths.has(parts[1]) || !paths.getAsJsonObject(parts[1]).has(parts[0])) missing.add(route);
        }
        assertEquals(List.of(), missing, "HarnessClient calls unsafe-agent routes the server does not have");
        assertEquals(8, com.harness.llm.HarnessClient.UNSAFE_AGENT_ROUTES.size());
        // Negative control: a route the server does not have is reported.
        assertFalse(paths.has("/unsafe-agent/runs/{run_id}/approve-all"));
    }

    // -- negative controls: the checker reports each kind of drift ------------

    static class UnknownField { public String vulnerability_class; public String not_on_the_server; }
    static class WrongType { public boolean summary; }
    static class MissingRequired { public String url; }

    @Test
    void negativeControlUnknownFieldIsReported() throws IOException {
        List<String> p = problems(UnknownField.class, "Finding", false, schemas());
        assertEquals(1, p.size(), p.toString());
        assertTrue(p.get(0).contains("not_on_the_server"), p.toString());
    }

    @Test
    void negativeControlWrongTypeIsReported() throws IOException {
        List<String> p = problems(WrongType.class, "Finding", false, schemas());
        assertEquals(1, p.size(), p.toString());
        assertTrue(p.get(0).contains("summary"), p.toString());
    }

    @Test
    void negativeControlMissingRequiredPropertyOfASentClassIsReported() throws IOException {
        JsonObject schemas = schemas();
        assertFalse(problems(MissingRequired.class, "HttpExchange", true, schemas).isEmpty());
        // Read-only classes may leave properties out.
        assertEquals(List.of(), problems(MissingRequired.class, "HttpExchange", false, schemas));
    }

    // -- the checker --------------------------------------------------------

    static List<String> problems(Class<?> cls, String schemaName, boolean sent, JsonObject schemas) {
        List<String> out = new ArrayList<>();
        String where = cls.getSimpleName() + " -> " + schemaName;
        JsonObject schema = schemas.has(schemaName) ? schemas.getAsJsonObject(schemaName) : null;
        if (schema == null) { out.add(where + ": schema missing from the contract"); return out; }
        JsonObject props = schema.has("properties") ? schema.getAsJsonObject("properties") : new JsonObject();
        Set<String> javaFields = new LinkedHashSet<>();
        for (Field f : cls.getDeclaredFields()) {
            int mod = f.getModifiers();
            if (!Modifier.isPublic(mod) || Modifier.isStatic(mod)) continue;
            javaFields.add(f.getName());
            if (!props.has(f.getName())) {
                out.add(where + "." + f.getName() + ": not a property of the schema");
                continue;
            }
            Set<String> allowed = kinds(props.get(f.getName()).getAsJsonObject());
            String kind = javaKind(f.getGenericType());
            if (!compatible(kind, allowed)) {
                out.add(where + "." + f.getName() + ": Java " + kind + " vs schema " + allowed);
            }
        }
        if (sent && schema.has("required")) {
            for (JsonElement r : schema.getAsJsonArray("required")) {
                if (!javaFields.contains(r.getAsString())) {
                    out.add(where + "." + r.getAsString() + ": required by the server, absent in Java");
                }
            }
        }
        return out;
    }

    /** The JSON kinds a property schema admits: string, boolean, integer,
     * number, array, object, null, ref:Name, or any (no constraint). */
    static Set<String> kinds(JsonObject s) {
        Set<String> out = new LinkedHashSet<>();
        if (s.has("$ref")) {
            String ref = s.get("$ref").getAsString();
            out.add("ref:" + ref.substring(ref.lastIndexOf('/') + 1));
        }
        for (String key : new String[] {"anyOf", "oneOf", "allOf"}) {
            if (s.has(key)) {
                JsonArray options = s.getAsJsonArray(key);
                for (JsonElement o : options) out.addAll(kinds(o.getAsJsonObject()));
            }
        }
        if (s.has("type")) {
            JsonElement t = s.get("type");
            if (t.isJsonArray()) for (JsonElement x : t.getAsJsonArray()) out.add(x.getAsString());
            else out.add(t.getAsString());
        }
        if (out.isEmpty() || (out.size() == 1 && out.contains("null"))) out.add("any");
        return out;
    }

    static String javaKind(Type t) {
        Class<?> raw = t instanceof ParameterizedType p ? (Class<?>) p.getRawType() : (Class<?>) t;
        if (raw == String.class) return "string";
        if (raw == boolean.class || raw == Boolean.class) return "boolean";
        if (raw == int.class || raw == Integer.class || raw == long.class || raw == Long.class) return "integer";
        if (raw == double.class || raw == Double.class || raw == float.class || raw == Float.class) return "number";
        if (List.class.isAssignableFrom(raw)) return "array";
        if (Map.class.isAssignableFrom(raw) || raw == Object.class) return "object";
        String mapped = SCHEMA_OF.get(raw);
        return mapped != null ? "ref:" + mapped : "class:" + raw.getSimpleName();
    }

    static boolean compatible(String javaKind, Set<String> allowed) {
        if (allowed.contains("any") || allowed.contains(javaKind)) return true;
        // A Java number reads an integer; a Java object (Map) reads a model.
        if (javaKind.equals("number") && allowed.contains("integer")) return true;
        return javaKind.equals("object") && allowed.stream().anyMatch(k -> k.startsWith("ref:"));
    }
}
