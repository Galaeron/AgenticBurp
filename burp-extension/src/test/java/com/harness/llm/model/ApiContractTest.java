package com.harness.llm.model;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * REV-11: the extension's wire models against the harness API's committed OpenAPI document
 * (api/openapi.json, kept current by harness/test_api_contract.py). ApiContractDriftTest maps
 * each class to its schema and also checks types and required properties; this one matches by name.
 *
 * Gson maps JSON to these classes by field name and leaves a field the server no longer sends
 * at its default, without an error. So every field a model declares must be a property of the
 * server schema of the same name. A model with no server schema must be listed in
 * NO_SERVER_SCHEMA, so a new model cannot skip the check by accident.
 */
class ApiContractTest {

    /** Models whose server schema has another name or none; ApiContractDriftTest maps the renamed ones. */
    private static final Set<String> NO_SERVER_SCHEMA = Set.of(
            "ValidationSubmission",
            "ErrorBody", "ToolRec", "ObservationSubmission");

    static List<String> problems(JsonObject schemas, Class<?>[] models, Set<String> noSchema) {
        List<String> found = new ArrayList<>();
        for (Class<?> model : models) {
            if (!Modifier.isStatic(model.getModifiers()) || !Modifier.isPublic(model.getModifiers())) {
                continue;
            }
            String name = model.getSimpleName();
            if (!schemas.has(name)) {
                if (!noSchema.contains(name)) {
                    found.add(name + ": no server schema of that name, and not listed in NO_SERVER_SCHEMA");
                }
                continue;
            }
            JsonObject props = schemas.getAsJsonObject(name).getAsJsonObject("properties");
            for (Field field : model.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers()) || !Modifier.isPublic(field.getModifiers())) {
                    continue;
                }
                if (props == null || !props.has(field.getName())) {
                    found.add(name + "." + field.getName() + ": the server schema has no such property");
                }
            }
        }
        return found;
    }

    @Test
    @DisplayName("every field the extension's models read is a property the server declares")
    void modelsMatchTheServerSchemas() throws Exception {
        assertEquals(List.of(), problems(ApiContractDriftTest.schemas(), AnalysisModels.class.getDeclaredClasses(), NO_SERVER_SCHEMA));
    }

    @Test
    @DisplayName("the check fails on a field the server does not declare, and on an unlisted model")
    void checkCatchesDrift() throws Exception {
        JsonObject schemas = JsonParser.parseString(
                "{\"Finding\": {\"properties\": {\"summary\": {}}}}").getAsJsonObject();
        List<String> found = problems(schemas,
                new Class<?>[] {AnalysisModels.Finding.class, AnalysisModels.ToolRec.class}, Set.of());
        assertTrue(found.stream().anyMatch(p -> p.startsWith("Finding.confirmed:")), found.toString());
        assertTrue(found.stream().anyMatch(p -> p.startsWith("ToolRec:")), found.toString());
        assertFalse(found.stream().anyMatch(p -> p.startsWith("Finding.summary:")), found.toString());
    }
}
