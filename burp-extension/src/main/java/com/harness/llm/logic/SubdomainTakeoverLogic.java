package com.harness.llm.logic;

import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.Locale;
import java.util.function.UnaryOperator;

/**
 * subdomain_takeover_detection is passive: no request to the target, no
 * claim or registration anywhere. ValidationExecutor posts the captured
 * answer and the host's CNAME chain resolved here by DNS; the harness matches
 * provider fingerprints and judges.
 */
public final class SubdomainTakeoverLogic {

    /** Most CNAME hops followed. */
    static final int MAX_HOPS = 8;

    private SubdomainTakeoverLogic() {}

    /** The host's CNAME chain by DNS, or null when the lookup failed. */
    public static List<String> cnameChain(String host) {
        return cnameChain(host, SubdomainTakeoverLogic::dnsCname);
    }

    /**
     * Follows `lookup` (name -> its CNAME target, null = none) from `host`, at
     * most MAX_HOPS, stopping at a loop. Names are lowercased without the
     * trailing dot. Null when a lookup throws.
     */
    public static List<String> cnameChain(String host, UnaryOperator<String> lookup) {
        List<String> chain = new ArrayList<>();
        if (host == null || host.isBlank()) return chain;
        String name = normalize(host);
        try {
            for (int hop = 0; hop < MAX_HOPS; hop++) {
                String next = lookup.apply(name);
                if (next == null || next.isBlank()) break;
                next = normalize(next);
                if (next.equals(name) || chain.contains(next)) break;
                chain.add(next);
                name = next;
            }
        } catch (RuntimeException e) {
            return null;
        }
        return chain;
    }

    private static String normalize(String name) {
        String n = name.trim().toLowerCase(Locale.ROOT);
        return n.endsWith(".") ? n.substring(0, n.length() - 1) : n;
    }

    /** One CNAME query through the JDK's DNS provider (null = no CNAME). */
    static String dnsCname(String name) {
        Hashtable<String, String> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.dns.DnsContextFactory");
        try {
            DirContext ctx = new InitialDirContext(env);
            try {
                Attribute cname = ctx.getAttributes(name, new String[]{"CNAME"}).get("CNAME");
                return cname == null ? null : String.valueOf(cname.get());
            } finally {
                ctx.close();
            }
        } catch (NameNotFoundException e) {
            return null;
        } catch (NamingException e) {
            throw new IllegalStateException("DNS lookup failed for " + name + ": " + e.getMessage(), e);
        }
    }
}
