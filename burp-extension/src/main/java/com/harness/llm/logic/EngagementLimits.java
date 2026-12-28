package com.harness.llm.logic;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * The engagement's limits on one dispatched plan, checked on every send.
 *
 * The harness judged the plan's own request when it dispatched the plan. A plan can still
 * run past the end of the engagement window, and an arm can send to another path or host
 * than the captured request. The dispatch answer (engagement_limits) therefore carries the
 * seconds the window stays open, the one host allowed while hosts are excluded, and the
 * excluded paths. A path is read as harness/target_request_policy.py reads it;
 * excluded_path_cases.txt holds the cases both sides are tested on. A path that cannot be
 * read one way is refused.
 *
 * Montoya-free, so it is tested without the Burp API.
 */
public final class EngagementLimits {
    /** No engagement limit is set. */
    public static final EngagementLimits NONE = new EngagementLimits(null, null, List.of());

    /** Headers that name the path a server answers for (harness/request_meaning.py, REWRITE_HEADERS). */
    private static final Set<String> REWRITE_HEADERS = Set.of("x-original-url", "x-original-uri", "x-rewrite-url",
            "x-override-url", "x-forwarded-uri", "x-forwarded-path", "x-http-destinationurl");

    private final Long closesAtMillis;
    private final String onlyHost;
    private final List<String> excludedPaths;
    private final LongSupplier clock;

    public EngagementLimits(Long windowSeconds, String onlyHost, List<String> excludedPaths) {
        this(windowSeconds, onlyHost, excludedPaths, System::currentTimeMillis);
    }

    EngagementLimits(Long windowSeconds, String onlyHost, List<String> excludedPaths, LongSupplier clock) {
        this.clock = clock;
        this.closesAtMillis = windowSeconds == null ? null : clock.getAsLong() + windowSeconds * 1000;
        this.onlyHost = onlyHost;
        Set<String> compared = new LinkedHashSet<>();
        for (String path : excludedPaths) {
            compared.add(folded(path));
            String trimmed = normalized(trimmed(path));     // only dots and spaces: not "/" by it
            if (trimmed != null && !trimmed.equals("/")) compared.add(folded(trimmed));
        }
        this.excludedPaths = List.copyOf(compared);
    }

    /** Why no request may go to `url` now, or null when it may. */
    public String refusal(String url) {
        if (closesAtMillis != null && clock.getAsLong() >= closesAtMillis) {
            return "the engagement window or its daily hours have closed";
        }
        if (onlyHost == null && excludedPaths.isEmpty()) return null;
        int start = url == null ? -1 : url.indexOf("://");
        if (start < 0) return "the request's address cannot be read";
        String rest = url.substring(start + 3);
        int end = 0;
        while (end < rest.length() && "/?#".indexOf(rest.charAt(end)) < 0) end++;
        if (onlyHost != null && !onlyHost.equals(hostOf(rest.substring(0, end)))) {
            return "hosts are excluded by the engagement terms, and this request goes to another host than the plan's";
        }
        if (excludedPaths.isEmpty()) return null;
        String target = rest.substring(end);
        if (target.indexOf('\\') >= 0) return "the request's address is ambiguous: it holds a backslash";
        // Servers read a '#' as the end of the path or as part of it: both must be allowed.
        String denied = pathRefusal(cut(target, '?'));
        return denied != null ? denied : pathRefusal(cut(cut(target, '#'), '?'));
    }

    /** Why the header `name: value` may not be sent, or null: it can name an excluded path. */
    public String headerRefusal(String name, String value) {
        if (excludedPaths.isEmpty() || name == null || value == null
                || !REWRITE_HEADERS.contains(name.trim().toLowerCase(Locale.ROOT).replace('_', '-'))) return null;
        String named = value.trim();
        if (named.isEmpty()) return null;
        int scheme = named.indexOf("://");
        if (scheme >= 0 && named.substring(0, scheme).toLowerCase(Locale.ROOT).matches("https?")) {
            named = named.substring(scheme + 3);
            int slash = named.indexOf('/');
            named = slash < 0 ? "" : named.substring(slash + 1);
        }
        if (named.indexOf('\\') >= 0) return "the path in " + name + " is ambiguous";
        String denied = pathRefusal(cut("/" + named, '?'));
        return denied != null ? denied : pathRefusal(cut(cut("/" + named, '#'), '?'));
    }

    private String pathRefusal(String path) {
        String decoded = decoded(path.isEmpty() ? "/" : path);
        if (decoded == null) return "the request's path is ambiguous";
        // A NUL ends the path for some servers and is dropped by others.
        // Path parameters (/logout;x=1) are dropped by some servers and kept by others.
        String cutAtNul = cut(decoded, '\0'), withoutNul = decoded.replace("\0", "");
        Set<String> readings = new LinkedHashSet<>(List.of(cutAtNul, withoutNul,
                withoutParameters(cutAtNul), withoutParameters(withoutNul)));
        // So are dots and spaces at the end of a segment (Windows).
        for (String reading : List.copyOf(readings)) readings.add(trimmed(reading));
        for (String reading : readings) {
            String plain = normalized(reading);
            if (plain == null) return "the request's path is ambiguous";
            plain = folded(plain);
            for (String prefix : excludedPaths) {
                if (prefix.equals("/") || plain.equals(prefix) || plain.startsWith(prefix + "/")) {
                    return "the engagement's limits exclude this path (transport.excluded_path_prefixes)";
                }
            }
        }
        return null;
    }

    private static String withoutParameters(String path) {
        return path.replaceAll(";[^/]*", "");
    }

    /** `path` with the dots and spaces at the end of each segment removed. */
    private static String trimmed(String path) {
        String[] segments = path.split("/", -1);
        for (int i = 0; i < segments.length; i++) {
            String bare = segments[i].replaceAll(" +$", "");
            segments[i] = bare.equals(".") || bare.equals("..") ? bare : segments[i].replaceAll("[. ]+$", "");
        }
        return String.join("/", segments);
    }

    /** `path` for a comparison without regard to capitals. */
    private static String folded(String path) {
        return path.toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT);
    }

    private static String hostOf(String authority) {
        if (authority.indexOf('@') >= 0) return null;
        String host = authority.startsWith("[") ? cut(authority.substring(1), ']') : cut(authority, ':');
        return host.toLowerCase(Locale.ROOT);
    }

    private static String cut(String text, char at) {
        int i = text.indexOf(at);
        return i < 0 ? text : text.substring(0, i);
    }

    /** `path` percent-decoded until nothing changes, or null when it cannot be read one way. */
    private static String decoded(String path) {
        if (!path.startsWith("/")) return null;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c <= ' ' || c > '~' || c == '\\') return null;
        }
        for (int round = 0; round < 4; round++) {
            String next = decodedOnce(path);
            if (next == null || next.equals(path)) return next;
            path = next;
        }
        return null;
    }

    private static String decodedOnce(String path) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < path.length(); ) {
            if (path.charAt(i) != '%') { out.append(path.charAt(i++)); continue; }
            ByteBuffer bytes = ByteBuffer.allocate(path.length());
            for (; i < path.length() && path.charAt(i) == '%'; i += 3) {
                int high = i + 2 < path.length() ? hex(path.charAt(i + 1)) : -1;
                int low = i + 2 < path.length() ? hex(path.charAt(i + 2)) : -1;
                if (high < 0 || low < 0) return null;
                bytes.put((byte) (high * 16 + low));
            }
            try {   // a new decoder reports malformed UTF-8 instead of replacing it
                out.append(StandardCharsets.UTF_8.newDecoder().decode(bytes.flip()));
            } catch (CharacterCodingException e) {
                return null;
            }
        }
        return out.toString();
    }

    private static int hex(char c) {
        return c > '~' ? -1 : Character.digit(c, 16);
    }

    /** `path` without empty, "." and ".." segments, or null when it holds a control character. */
    private static String normalized(String path) {
        ArrayDeque<String> kept = new ArrayDeque<>();
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c < ' ' || c == 127 || c == '\\') return null;
        }
        for (String segment : path.split("/")) {
            if (segment.equals("..")) kept.pollLast();
            else if (!segment.isEmpty() && !segment.equals(".")) kept.addLast(segment);
        }
        return "/" + String.join("/", kept);
    }
}
