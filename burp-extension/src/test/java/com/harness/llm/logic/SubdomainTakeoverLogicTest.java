package com.harness.llm.logic;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

public final class SubdomainTakeoverLogicTest {

    @Test
    void followsTheChainNormalized() {
        Map<String, String> dns = Map.of("www.example.com", "Shop.Example.NET.", "shop.example.net", "x.github.io.");
        assertEquals(List.of("shop.example.net", "x.github.io"),
                SubdomainTakeoverLogic.cnameChain("WWW.example.com", dns::get));
    }

    @Test
    void noCnameIsAnEmptyChain() {
        assertEquals(List.of(), SubdomainTakeoverLogic.cnameChain("example.com", n -> null));
    }

    @Test
    void stopsAtALoopAndAtTheHopLimit() {
        assertEquals(List.of("b", "a"), SubdomainTakeoverLogic.cnameChain("a", n -> n.equals("a") ? "b" : "a"));
        assertEquals(SubdomainTakeoverLogic.MAX_HOPS,
                SubdomainTakeoverLogic.cnameChain("h", n -> n + "x").size());
    }

    @Test
    void aFailedLookupIsNullNotAnEmptyChain() {
        assertNull(SubdomainTakeoverLogic.cnameChain("example.com", n -> { throw new IllegalStateException("down"); }));
    }

    @Test
    void anNxdomainTargetIsADanglingChain() {
        Map<String, String> dns = Map.of("docs.example.com", "Gone-App.herokuapp.com.");
        SubdomainTakeoverLogic.Chain c = SubdomainTakeoverLogic.resolve("docs.example.com", n -> {
            if (dns.containsKey(n)) return dns.get(n);
            throw new SubdomainTakeoverLogic.NoSuchNameException(n);
        });
        assertEquals(List.of("gone-app.herokuapp.com"), c.names());
        assertTrue(c.dangling());
    }

    @Test
    void aTargetThatExistsIsNotDangling() {
        SubdomainTakeoverLogic.Chain c = SubdomainTakeoverLogic.resolve("docs.example.com",
                n -> n.equals("docs.example.com") ? "x.github.io" : null);
        assertEquals(List.of("x.github.io"), c.names());
        assertFalse(c.dangling());
        assertNull(SubdomainTakeoverLogic.resolve("a", n -> { throw new IllegalStateException("timeout"); }));
    }
}
