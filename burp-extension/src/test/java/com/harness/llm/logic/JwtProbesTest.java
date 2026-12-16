package com.harness.llm.logic;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static com.harness.llm.logic.JwtProbes.*;
import static org.junit.jupiter.api.Assertions.*;

public final class JwtProbesTest {

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String realToken() {
        String header = b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
        String payload = b64("{\"user_id\":1,\"role\":\"user\"}");
        return header + "." + payload + ".realsignaturebytes";
    }

    // --- shape detection ---

    @Test
    @DisplayName("a real three-segment token looks like a JWT")
    void realTokenLooksLikeJwt() {
        assertTrue(looksLikeJwt(realToken()));
    }

    @Test
    @DisplayName("an opaque non-JWT token does not look like a JWT")
    void opaqueTokenDoesNotLookLikeJwt() {
        assertFalse(looksLikeJwt("opaque-api-key-12345"));
    }

    @Test
    @DisplayName("null and malformed tokens do not look like a JWT")
    void nullAndMalformedAreNotJwt() {
        assertFalse(looksLikeJwt(null));
        assertFalse(looksLikeJwt("only.two"));
        assertFalse(looksLikeJwt(""));
    }

    // --- forging ---

    @Test
    @DisplayName("forgeAlgNone rewrites the header to alg:none, keeps the original payload untouched, empties the signature")
    void forgeAlgNoneRewritesHeaderOnly() {
        String original = realToken();
        String forged = forgeAlgNone(original);
        assertNotNull(forged);
        String[] parts = forged.split("\\.", -1);
        assertEquals(3, parts.length);
        String decodedHeader = new String(Base64.getUrlDecoder().decode(pad(parts[0])), StandardCharsets.UTF_8);
        assertTrue(decodedHeader.contains("\"alg\":\"none\""));
        // payload must be byte-for-byte unchanged -- this probes signature
        // verification, not claim tampering
        assertEquals(original.split("\\.", -1)[1], parts[1]);
        assertEquals("", parts[2]);
    }

    @Test
    @DisplayName("forgeAlgNone returns null for a non-JWT-shaped token")
    void forgeAlgNoneRejectsNonJwt() {
        assertNull(forgeAlgNone("not-a-jwt"));
    }

    @Test
    @DisplayName("forgeGarbledSignature keeps header and payload, replaces only the signature")
    void forgeGarbledSignatureKeepsHeaderAndPayload() {
        String original = realToken();
        String forged = forgeGarbledSignature(original);
        String[] originalParts = original.split("\\.", -1);
        String[] forgedParts = forged.split("\\.", -1);
        assertEquals(originalParts[0], forgedParts[0]);
        assertEquals(originalParts[1], forgedParts[1]);
        assertNotEquals(originalParts[2], forgedParts[2]);
    }

    private static String pad(String s) {
        int rem = s.length() % 4;
        return rem == 0 ? s : s + "=".repeat(4 - rem);
    }

    // ---------------------------------------------------------------- RV-N N2
    private static final String RVN_JWT = "eyJhbGciOiJIUzI1NiJ9.e30.c2ln";

    private static List<Map.Entry<String, String>> hs(String... nameValuePairs) {
        List<Map.Entry<String, String>> h = new java.util.ArrayList<>();
        for (int i = 0; i < nameValuePairs.length; i += 2) h.add(Map.entry(nameValuePairs[i], nameValuePairs[i + 1]));
        return h;
    }

    @Test
    @DisplayName("N2: a JWT is found in Authorization first, then another header, then a cookie")
    void carrierFoundWhereverTheTokenIs() {
        Carrier auth = findCarrier(hs("Cookie", "token=" + RVN_JWT, "Authorization", "Bearer " + RVN_JWT));
        assertEquals("header Authorization", auth.describe());
        assertEquals("Bearer x", auth.headerValue("x"));

        Carrier header = findCarrier(hs("Cookie", "token=" + RVN_JWT, "X-Access-Token", RVN_JWT));
        assertEquals("header X-Access-Token", header.describe());
        assertEquals("x", header.headerValue("x"));

        Carrier bearer = findCarrier(hs("X-Auth", "Bearer " + RVN_JWT));
        assertEquals("Bearer x", bearer.headerValue("x"));

        Carrier cookie = findCarrier(hs("Cookie", "theme=dark; token=\"" + RVN_JWT + "\""));
        assertTrue(cookie.cookie());
        assertEquals(RVN_JWT, cookie.token());
        assertEquals("Cookie", cookie.headerName());
        assertEquals("token=x", cookie.headerValue("x"));
    }

    @Test
    @DisplayName("N2: a dotted value outside Authorization must decode as a JWT header to count")
    void dottedValuesAreNotTokens() {
        assertNull(findCarrier(hs("Cookie", "host=www.shop.example; v=1.2.3")));
        assertNull(findCarrier(hs("X-Version", "1.2.3", "X-Host", "www.shop.example")));
        assertNull(findCarrier(hs("Accept", "text/html")));
        assertTrue(isDecodableJwt(RVN_JWT));
        assertFalse(isDecodableJwt("www.shop.example"));
        assertFalse(isDecodableJwt("e30.e30.c2ln"));
        assertFalse(isDecodableJwt(null));
    }

    @Test
    @DisplayName("N2: credential headers are recognized by name or by value")
    void credentialHeadersRecognized() {
        for (String name : new String[] {"Cookie", "Authorization", "Proxy-Authorization", "X-Auth-Token",
                "X-Api-Key", "X-API_KEY", "X-Session-Id", "X-Client-Secret", "X-JWT"}) {
            assertTrue(isCredentialHeader(name, "v"), name);
        }
        assertTrue(isCredentialHeader("X-Custom", "Basic dXNlcjpwYXNz"));
        assertTrue(isCredentialHeader("X-Custom", RVN_JWT));
        for (String name : new String[] {"Accept", "User-Agent", "X-Requested-With", "Content-Type", "Referer"}) {
            assertFalse(isCredentialHeader(name, "text/html"), name);
        }
        assertFalse(isCredentialHeader(null, "Bearer x"));
    }

    @Test
    @DisplayName("Q3: only cookies that are neither the carrier nor credential- or session-like are kept")
    void nonCredentialCookiesKept() {
        Carrier header = new Carrier(false, "Authorization", "Bearer ", RVN_JWT);
        Carrier cookie = new Carrier(true, "jwt_cookie", "", RVN_JWT);
        assertEquals("tenant=acme; lang=en", nonCredentialCookies("tenant=acme; lang=en", header));
        assertEquals("tenant=acme", nonCredentialCookies("tenant=acme; jwt_cookie=" + RVN_JWT, cookie), "never the carrier");
        for (String credential : new String[] {"session=x", "auth_state=x", "csrf_token=x", "api_key=x", "PHPSESSID=x",
                "connect.sid=x", "sid=x", "remember_me=x", "login=x", "refresh=x", "other=" + RVN_JWT, "x=Bearer abc"}) {
            assertNull(nonCredentialCookies(credential, header), credential);
        }
        assertEquals("theme=dark", nonCredentialCookies("PHPSESSID=x; theme=dark; ; =y; noeq", header));
        assertNull(nonCredentialCookies(null, header));

        assertEquals("tenant=acme; jwt_cookie=T", cookieHeaderWith("tenant=acme", cookie, "T"));
        assertEquals("tenant=acme", cookieHeaderWith("tenant=acme", header, "T"), "a header carrier goes in its header");
    }
}
