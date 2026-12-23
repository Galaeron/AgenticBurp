package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;


import static com.harness.llm.logic.XxeCollaboratorLogic.*;
import static org.junit.jupiter.api.Assertions.*;

public final class XxeCollaboratorLogicTest {

    @Test
    @DisplayName("Content-Type application/xml is XML-like even with a non-XML-looking body")
    void contentTypeXmlIsRecognized() {
        assertTrue(isXmlLike("application/xml", "whatever"));
        assertTrue(isXmlLike("text/xml; charset=utf-8", "whatever"));
    }

    @Test
    @DisplayName("body starting with an XML declaration is recognized regardless of Content-Type")
    void xmlDeclarationBodyIsRecognized() {
        assertTrue(isXmlLike("text/plain", "<?xml version=\"1.0\"?><foo>bar</foo>"));
    }

    @Test
    @DisplayName("body starting with a root element (no declaration) is recognized")
    void bareRootElementIsRecognized() {
        assertTrue(isXmlLike(null, "<foo><bar>baz</bar></foo>"));
    }

    @Test
    @DisplayName("JSON body with no XML Content-Type is not XML-like")
    void jsonBodyIsNotXml() {
        assertFalse(isXmlLike("application/json", "{\"foo\": \"bar\"}"));
    }

    @Test
    @DisplayName("empty or null body with no XML content-type is not XML-like")
    void emptyBodyIsNotXml() {
        assertFalse(isXmlLike("application/json", ""));
        assertFalse(isXmlLike(null, null));
    }

    @Test
    @DisplayName("buildPayload embeds the collaborator host in a SYSTEM entity URL")
    void payloadEmbedsCollaboratorHost() {
        String payload = buildPayload("abc123.collaborator.example");
        assertTrue(payload.contains("abc123.collaborator.example"));
        assertTrue(payload.contains("<!ENTITY xxe SYSTEM"));
        assertTrue(payload.contains("&xxe;"));
    }
}
