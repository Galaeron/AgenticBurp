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

    @Test
    @DisplayName("each control holds the same address and declares no external entity")
    void controlsDeclareNoExternalEntity() {
        String host = "abc123.collaborator.example";
        String entity = Document.ENTITY.build(host);
        assertEquals(buildPayload(host), entity);
        assertEquals(entity.length(), Document.PLAIN_ENTITY.build(host).length());
        for (Document control : new Document[] {Document.PLAIN_ENTITY, Document.COMMENT}) {
            assertTrue(control.isControl());
            assertTrue(control.build(host).contains("\"http://" + host + "/xxe\""));
            assertFalse(control.build(host).contains("ENTITY xxe SYSTEM"));
        }
        assertFalse(Document.ENTITY.isControl());
        assertTrue(Document.COMMENT.build(host).contains("<!--TITY xxe SYSTEM"));
    }

    @Test
    @DisplayName("a control parses, and resolves nothing")
    void controlsAreWellFormed() throws Exception {
        for (Document control : new Document[] {Document.PLAIN_ENTITY, Document.COMMENT}) {
            var builder = javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder();
            builder.setEntityResolver((publicId, systemId) -> { throw new IllegalStateException(systemId); });
            var doc = builder.parse(new java.io.ByteArrayInputStream(
                    control.build("abc123.collaborator.example").getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            assertEquals("harness", doc.getDocumentElement().getTagName());
        }
    }

    @Test
    @DisplayName("the closing order holds each side as often, both kinds of control, and is not fixed")
    void closingOrderIsBalancedAndShuffled() {
        var random = new java.util.Random(20261229);
        var orders = new java.util.HashSet<java.util.List<Boolean>>();
        for (int run = 0; run < 200; run++) {
            var order = closingOrder(3, random);
            assertEquals(6, order.size());
            assertEquals(3, order.stream().filter(Document::isControl).count());
            assertTrue(order.contains(Document.PLAIN_ENTITY) && order.contains(Document.COMMENT));
            orders.add(order.stream().map(Document::isControl).toList());
        }
        assertEquals(20, orders.size());    // every one of the C(6, 3) orders
        assertEquals(16, closingOrder(repeats("GET"), random).size());
        assertEquals(6, closingOrder(repeats("POST"), random).size());
    }
}
