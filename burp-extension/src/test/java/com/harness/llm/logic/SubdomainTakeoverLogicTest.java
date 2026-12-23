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
}
