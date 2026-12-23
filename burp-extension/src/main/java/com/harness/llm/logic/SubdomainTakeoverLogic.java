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

    /** A lookup's answer: the name does not exist (NXDOMAIN). */
    public static final class NoSuchNameException extends RuntimeException {
        public NoSuchNameException(String name) { super(name); }
    }

    /**
     * A host's CNAME targets in order (the host excluded), and whether the
     * last name queried does not exist (NXDOMAIN): a dangling chain.
     */
    public record Chain(List<String> names, boolean dangling) {}

    /** The host's CNAME chain by DNS, or null when the lookup failed. */
    public static Chain resolve(String host) {
        return resolve(host, SubdomainTakeoverLogic::dnsCname);
    }

    /** The CNAME targets only, or null when the lookup failed. */
    public static List<String> cnameChain(String host, UnaryOperator<String> lookup) {
        Chain c = resolve(host, lookup);
        return c == null ? null : c.names();
    }

    /**
     * Follows `lookup` (name -> its CNAME target, null = none,
     * NoSuchNameException = NXDOMAIN) from `host`, at most MAX_HOPS, stopping
     * at a loop. Names are lowercased without the trailing dot. Null when a
     * lookup fails otherwise. The harness's cname_chain walks the same way.
     */
    public static Chain resolve(String host, UnaryOperator<String> lookup) {
        List<String> chain = new ArrayList<>();
        if (host == null || host.isBlank()) return new Chain(chain, false);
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
        } catch (NoSuchNameException e) {
            return new Chain(chain, true);
        } catch (RuntimeException e) {
            return null;
        }
        return new Chain(chain, false);
    }

    private static String normalize(String name) {
        String n = name.trim().toLowerCase(Locale.ROOT);
        return n.endsWith(".") ? n.substring(0, n.length() - 1) : n;
    }

    /** One CNAME query through the JDK's DNS provider (null = no CNAME; NoSuchNameException = NXDOMAIN). */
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
            throw new NoSuchNameException(name);
        } catch (NamingException e) {
            throw new IllegalStateException("DNS lookup failed for " + name + ": " + e.getMessage(), e);
        }
    }
}
