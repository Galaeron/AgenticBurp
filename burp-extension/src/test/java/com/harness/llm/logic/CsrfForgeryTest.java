package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Random;

import static com.harness.llm.logic.CsrfForgery.*;
import static org.junit.jupiter.api.Assertions.*;

public final class CsrfForgeryTest {


    @Test
    @DisplayName("known CSRF token names are recognized case-insensitively")
    void tokenNamesRecognized() {
        assertTrue(looksLikeCsrfTokenName("csrf_token"));
        assertTrue(looksLikeCsrfTokenName("X-CSRF-Token"));
        assertTrue(looksLikeCsrfTokenName("csrfmiddlewaretoken"));
        assertTrue(looksLikeCsrfTokenName("authenticity_token"));
        assertTrue(looksLikeCsrfTokenName("__RequestVerificationToken"));
        assertFalse(looksLikeCsrfTokenName("quantity"));
        assertFalse(looksLikeCsrfTokenName(null));
    }

    @Test
    @DisplayName("safe methods are recognized")
    void safeMethodsRecognized() {
        assertTrue(isSafeMethod("GET"));
        assertTrue(isSafeMethod("head"));
        assertTrue(isSafeMethod("OPTIONS"));
        assertFalse(isSafeMethod("POST"));
        assertFalse(isSafeMethod("PUT"));
        assertFalse(isSafeMethod("DELETE"));
    }

    @Test
    @DisplayName("only 2xx counts as success")
    void successIsTwoHundredRange() {
        assertTrue(isSuccess(200));
        assertTrue(isSuccess(204));
        assertFalse(isSuccess(302));
        assertFalse(isSuccess(403));
        assertFalse(isSuccess(-1));
    }

    // ---------------------------------------------------------------- RV-N N1
    @Test
    @DisplayName("N2: only headers a cross-site page can make the browser send are kept")
    void crossSiteSendableHeaders() {
        for (String h : new String[] {"Cookie", "Content-Type", "Referer", "Origin", "Host", "User-Agent",
                "Accept-Language", "Sec-Fetch-Site", "sec-ch-ua", ":authority"}) {
            assertTrue(isCrossSiteSendableHeader(h), h);
        }
        for (String h : new String[] {"Authorization", "X-Auth-Token", "X-CSRF-Token", "X-Requested-With",
                "X-Api-Key", "X-Session-Id", "Proxy-Authorization"}) {
            assertFalse(isCrossSiteSendableHeader(h), h);
        }
        assertFalse(isCrossSiteSendableHeader(null));
    }

    @Test
    @DisplayName("Q1: the forged request carries a foreign page's Origin, no Referer and cross-site Fetch Metadata")
    void crossSiteBrowserHeadersAreAForeignPagesOwn() {
        var https = crossSiteBrowserHeaders("https://shop.example/profile/update", false);
        assertEquals("https://" + CROSS_SITE_PAGE_HOST, https.get("Origin"));
        assertTrue(https.containsKey("Referer") && https.get("Referer") == null, "Referer removed");
        assertEquals("cross-site", https.get("Sec-Fetch-Site"), "browsers send Fetch Metadata to https");
        assertEquals("navigate", https.get("Sec-Fetch-Mode"));
        assertEquals("document", https.get("Sec-Fetch-Dest"));
        assertTrue(https.containsKey("Sec-Fetch-User") && https.get("Sec-Fetch-User") == null, "no user activation");
        assertTrue(CROSS_SITE_PAGE_HOST.endsWith(".invalid"), "a reserved name, never a real site");

        var http = crossSiteBrowserHeaders("HTTP://shop.example/x", false);
        assertEquals("http://" + CROSS_SITE_PAGE_HOST, http.get("Origin"), "same scheme as the target");
        assertNull(http.get("Sec-Fetch-Site"), "no Fetch Metadata to plain http unless the capture had it");
        assertTrue(http.containsKey("Sec-Fetch-Site"), "a captured value is still removed");
        assertEquals("cross-site", crossSiteBrowserHeaders("http://localhost:8080/x", true).get("Sec-Fetch-Site"));
        assertEquals("https://" + CROSS_SITE_PAGE_HOST, crossSiteBrowserHeaders(null, false).get("Origin"));
    }

    @Test
    @DisplayName("Q2: only POST with a form enctype (or no body type) is sent cross-site without a preflight")
    void preflightReasons() {
        assertNull(preflightReason("POST", null));
        assertNull(preflightReason("POST", "application/x-www-form-urlencoded"));
        assertNull(preflightReason("post", "multipart/form-data; boundary=----x"));
        assertNull(preflightReason("POST", "Text/Plain;charset=UTF-8"));
        assertNull(preflightReason("GET", "application/json"), "a safe method is INVALID, not a preflight case");
        String json = preflightReason("POST", "application/json; charset=utf-8");
        assertTrue(json != null && json.contains("application/json") && json.contains("preflight"), json);
        assertNotNull(preflightReason("POST", "application/xml"));
        assertNotNull(preflightReason("POST", "text/plainx"), "an essence match, not a prefix");
        for (String m : new String[] {"PUT", "PATCH", "DELETE"}) {
            String reason = preflightReason(m, "application/x-www-form-urlencoded");
            assertTrue(reason != null && reason.contains(m) && reason.contains("preflight"), m + ": " + reason);
        }
        assertTrue(canSendAsTextPlain("POST", "application/json"));
        assertFalse(canSendAsTextPlain("PUT", "application/json"), "no-cors fetch() sends only GET, HEAD and POST");
        assertFalse(canSendAsTextPlain("POST", "application/x-www-form-urlencoded"), "already a simple request");
        assertFalse(canSendAsTextPlain(null, "application/json"));

        var fetch = textPlainFetchHeaders(crossSiteBrowserHeaders("https://shop.example/x", false));
        assertEquals("text/plain;charset=UTF-8", fetch.get("Content-Type"));
        assertEquals("no-cors", fetch.get("Sec-Fetch-Mode"));
        assertEquals("empty", fetch.get("Sec-Fetch-Dest"));
        assertEquals(java.util.Set.of("Content-Type"),
                textPlainFetchHeaders(crossSiteBrowserHeaders("http://shop.example/x", false)).keySet(),
                "no Fetch Metadata to add where the browser sends none");
    }

    @Test
    @DisplayName("N1: the change marker goes only on free-text fields, never credentials, contacts, links or ids")
    void markableFields() {
        assertTrue(isMarkableField("display_name", "Alice"));
        assertTrue(isMarkableField("bio", "Hello there"));
        assertTrue(isMarkableField("title", "Q3 plan"));
        assertFalse(isMarkableField("password", "Secret1"));
        assertFalse(isMarkableField("email", "alice"));
        assertFalse(isMarkableField("contact", "a@b.example"));
        assertFalse(isMarkableField("username", "alice"));
        assertFalse(isMarkableField("redirect", "home"));
        assertFalse(isMarkableField("website", "https://example.test"));
        assertFalse(isMarkableField("user_id", "abc"));
        assertFalse(isMarkableField("id", "abc"));
        assertFalse(isMarkableField("qty", "2"));
        assertFalse(isMarkableField("subscribe", "on"));
        assertFalse(isMarkableField("csrf_token", "abc"));
        assertFalse(isMarkableField("note", " "));
        assertFalse(isMarkableField("note", "x".repeat(201)));
        assertFalse(isMarkableField(null, "Alice"));
        assertFalse(isMarkableField("note", null));
    }

    @Test
    @DisplayName("N1: change markers are unique lower-case letters")
    void changeMarkersAreLettersOnly() {
        Random r = new Random(7);
        String a = newChangeMarker(r);
        String b = newChangeMarker(r);
        assertTrue(a.matches("csrfmark[a-z]{10}"), a);
        assertNotEquals(a, b);
    }
}
