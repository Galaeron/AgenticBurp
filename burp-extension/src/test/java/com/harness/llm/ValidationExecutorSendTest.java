package com.harness.llm;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import com.harness.llm.FakeMontoya.Reply;
import com.harness.llm.FakeMontoya.Run;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.harness.llm.FakeMontoya.at;
import static com.harness.llm.FakeMontoya.exchange;
import static com.harness.llm.FakeMontoya.executeUnder;
import static com.harness.llm.FakeMontoya.executeWithPool;
import static com.harness.llm.FakeMontoya.headerOf;
import static com.harness.llm.FakeMontoya.headers;
import static com.harness.llm.FakeMontoya.permissive;
import static com.harness.llm.FakeMontoya.request;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What ValidationExecutor lets out, through the public execute() path: every request is in
 * scope at the moment it is sent, whichever exchange it came from, and a header probe is
 * judged only when the request really carries it.
 */
final class ValidationExecutorSendTest {
    private static final String OTHER = "https://other.example";
    private MontoyaObjectFactory previousFactory;

    @BeforeEach void installFactory() { previousFactory = FakeMontoya.installParameterFactory(); }
    @AfterEach void restore() {
        ObjectFactoryLocator.FACTORY = previousFactory;
        FakeMontoya.DROPPED_HEADERS.clear();
    }

    private static HttpRequest get(String path) {
        return request("GET", path, "", headers("Cookie", "session=synthetic"));
    }

    /** logout_invalidation_compare replays the one other exchange in the pool, `picked`. */
    private static Run logout(HttpRequest picked) throws Exception {
        List<HttpRequestResponse> pool = List.of(exchange(picked, Reply.of(200, "mine")));
        return executeWithPool(pool, permissive(), body -> { }, "logout_invalidation_compare",
                get("/logout"), Reply.of(200, "bye"), r -> Reply.of(200, "mine"));
    }

    private static void assertRefused(Run run, String detail) {
        assertEquals("REFUSED", run.outcome());
        assertTrue(run.outcomeDetail().contains(detail), run.outcomeDetail());
        assertNull(run.observation(), "a refused run has nothing to judge");
        assertEquals("error", run.submission().status);
        assertTrue(run.submission().summary.contains(detail), run.submission().summary);
    }

    @Test
    @DisplayName("a picked exchange on a host out of scope is not sent, and the result says which host")
    void aPickedOutOfScopeExchangeIsNotSent() throws Exception {
        Run run = logout(at(OTHER, () -> false, get("/account")));
        assertEquals(List.of(), run.sent());
        assertRefused(run, "Out of scope: other.example is not in Burp's target scope; the request to it was not sent.");
        assertFalse(run.outcomeDetail().contains("policy"), run.outcomeDetail());
    }

    @Test
    @DisplayName("control: a picked exchange in scope is replayed with its cookie, on this host or another")
    void aPickedInScopeExchangeIsSent() throws Exception {
        for (HttpRequest picked : List.of(get("/account"), at(OTHER, () -> true, get("/account")))) {
            Run run = logout(picked);
            assertEquals(2, run.sent().size());   // the replay and its anonymous control
            assertEquals("session=synthetic", headerOf(run.sent().get(0), "Cookie"));
            assertNotNull(run.observation().logout_invalidation);
        }
    }

    @Test
    @DisplayName("the scope is asked at every send: a host taken out of scope meanwhile gets nothing more")
    void theScopeIsReadAtEverySend() throws Exception {
        AtomicBoolean inScope = new AtomicBoolean(true);
        HttpRequest captured = at(FakeMontoya.ORIGIN, inScope::get, request("GET", "/order", "", headers(), Map.of("price", "10")));
        Run run = executeUnder(permissive(), "workflow_replay_compare", captured, Reply.of(200, "ok"), r -> {
            inScope.set(false);
            return Reply.of(200, "ok");
        });
        assertEquals(1, run.sent().size());
        assertRefused(run, "Out of scope: shop.example");
    }

    @Test
    @DisplayName("a redirect to another host is an answer, not a next request: nothing goes there")
    void aRedirectIsNotFollowed() throws Exception {
        Run run = executeUnder(permissive(), "cors_misconfiguration_detection", get("/account"), Reply.of(200, "ok"),
                r -> new Reply(302, "", headers("Location", OTHER + "/login")));
        assertEquals(1, run.sent().size());
        assertTrue(run.sent().get(0).url().startsWith(FakeMontoya.ORIGIN + "/"));
        assertEquals(302, run.observation().cors.status_code);
    }

    /** Each arm that probes with a header the capture does not have. */
    private static final Map<String, List<String>> HEADER_PROBES = Map.of(
            "cors_misconfiguration_detection", List.of("Origin", "https://evil-harness-probe.example"),
            "websocket_cswsh_validation", List.of("Origin", "https://evil-harness-probe.example"),
            "http_request_smuggling_detection", List.of("Transfer-Encoding", "chunked"));

    private static Run probe(String capability) throws Exception {
        return executeUnder(permissive(), capability, request("GET", "/feed", "",
                headers("Cookie", "session=synthetic", "Upgrade", "websocket")), Reply.of(200, "ok"), r -> Reply.of(403, "no"));
    }

    @Test
    @DisplayName("a header probe is on the request although the capture had no such header, once")
    void aMissingHeaderIsAdded() throws Exception {
        for (var arm : HEADER_PROBES.entrySet()) {
            Run run = probe(arm.getKey());
            assertEquals(1, run.sent().size(), arm.getKey());
            assertEquals(arm.getValue().get(1), headerOf(run.sent().get(0), arm.getValue().get(0)), arm.getKey());
            assertNotNull(run.observation(), arm.getKey());
        }
        // A copy the capture had is replaced.
        Run run = executeUnder(permissive(), "cors_misconfiguration_detection",
                request("GET", "/feed", "", headers("origin", FakeMontoya.ORIGIN)), Reply.of(200, "ok"), r -> Reply.of(200, "ok"));
        assertEquals(1, run.sent().get(0).headers().stream().filter(h -> h.name().equalsIgnoreCase("Origin")).count());
        assertEquals("https://evil-harness-probe.example", headerOf(run.sent().get(0), "Origin"));
    }

    @Test
    @DisplayName("a probe the request does not carry is not sent and not judged: the result is not tested")
    void aProbeThatIsNotOnTheRequestIsNotTested() throws Exception {
        for (var arm : HEADER_PROBES.entrySet()) {
            FakeMontoya.DROPPED_HEADERS.add(arm.getValue().get(0));
            Run run = probe(arm.getKey());
            assertEquals(List.of(), run.sent(), arm.getKey());
            assertNull(run.observation(), arm.getKey());
            assertEquals("NOT TESTED", run.outcome(), arm.getKey());
            assertEquals("error", run.submission().status, arm.getKey());   // blocked, never tested clean
            assertTrue(run.submission().summary.startsWith("Not tested: the request could not be given the header "
                    + arm.getValue().get(0)), run.submission().summary);
        }
    }
}
