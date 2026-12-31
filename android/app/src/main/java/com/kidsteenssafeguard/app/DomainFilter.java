package com.kidsteenssafeguard.app;

import java.net.IDN;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Decides whether a DNS query name is blocked.
 * Order: allowed list (wins over everything) -> parent's blocked list -> built-in adult list
 * -> adult keyword heuristic (ported from the Windows 4.0.1 check_adult_heuristic).
 * Family DNS (Cloudflare 1.1.1.3) handles the adult categories for everything else.
 */
public final class DomainFilter {
    private DomainFilter() {}

    public static final List<String> DEFAULT_SITES = Arrays.asList(
            "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
            "youporn.com", "onlyfans.com", "chaturbate.com", "stripchat.com");

    /** DoH/DoT discovery names: answering NXDOMAIN makes browsers use normal DNS, which we filter. */
    public static final List<String> DOH_DISCOVERY = Arrays.asList("use-application-dns.net");

    static final Set<String> ADULT_TLDS = new HashSet<String>(Arrays.asList("xxx", "adult", "porn", "sex"));

    static final String[] SAFE_HEURISTIC_TLDS = {".gov", ".edu", ".mil", ".ac.uk", ".gov.uk", ".edu.au", ".ac.jp"};

    static final Set<String> SAFE_HEURISTIC_DOMAINS = new HashSet<String>(Arrays.asList(
            "sussex.ac.uk", "sussex.edu", "sussex.com", "essex.ac.uk", "essex.gov.uk",
            "middlesex.ac.uk", "middlesex.edu", "wessex.org.uk",
            "therapist.com", "goodtherapy.org", "psychologytoday.com", "betterhelp.com", "talkspace.com",
            "analytics.google.com", "google-analytics.com", "plausible.io", "mixpanel.com",
            "amplitude.com", "segment.com", "datadoghq.com", "newrelic.com",
            "wikipedia.org", "wikimedia.org", "britannica.com", "merriam-webster.com",
            "dictionary.com", "cambridge.org", "oxfordlearnersdictionaries.com",
            "github.com", "githubusercontent.com", "gitlab.com", "stackoverflow.com",
            "python.org", "pypi.org", "npmjs.com", "microsoft.com", "apple.com",
            "google.com", "googleapis.com", "gstatic.com", "cloudflare.com",
            "amazon.com", "youtube.com", "youtu.be", "netflix.com",
            "khanacademy.org", "coursera.org", "edx.org",
            "cdc.gov", "nih.gov", "who.int", "mayoclinic.org", "webmd.com", "healthline.com", "nhs.uk",
            "cockpit-project.org", "peacocktv.com", "hancock.com", "babcock.com", "hitchcock.org",
            "dickssportinggoods.com", "dickies.com", "scunthorpe.gov.uk", "basspro.com",
            "shutterfly.com", "titanic.com", "titan.com", "titans.com", "compass.com", "classic.com"));

    static final String[] ADULT_SUBSTRING_KEYWORDS = {
            "porn", "xvideos", "xnxx", "xhamster", "redtube", "youporn", "youjizz",
            "spankbang", "eporner", "tnaflix", "drtuber", "txxx", "hclips", "upornia",
            "onlyfans", "chaturbate", "stripchat", "bongacams", "myfreecams", "livejasmin",
            "camsoda", "jerkmate", "brazzers", "bangbros", "naughtyamerica",
            "hentai", "nhentai", "hanime", "fakku", "rule34", "e621",
            "fapello", "coomer", "erome", "motherless", "literotica",
            "blowjob", "handjob", "footjob", "creampie", "gangbang", "bukkake", "bdsm",
            "camgirl", "camboy", "sexcam", "sexchat", "sextube", "sexvideo", "hotsex",
            "freesex", "livesex", "cybersex", "nudeceleb", "nudegirl", "nudevideo", "nudepic",
            "shemale", "ladyboy", "cuckold", "threesome", "dildo", "fleshlight",
            "stripclub", "striptease", "adultcam", "adultvideo", "adulttube",
            "xxxvideo", "xxxtube", "milfhub", "javhd", "javporn", "nsfw"};

    static final Set<String> ADULT_EXACT_TOKENS = new HashSet<String>(Arrays.asList(
            "sex", "xxx", "adult", "adults", "nude", "nudes", "naked",
            "erotic", "erotica", "fetish", "milf", "milfs", "escort", "escorts",
            "pussy", "boob", "boobs", "tits", "titties", "cock", "cocks", "dick", "dicks",
            "anal", "cum", "cumshot", "fap", "fapping", "slut", "sluts", "whore", "whores",
            "orgy", "lewd", "cam4", "livecam", "livecams", "beeg", "r34",
            "incest", "hookup", "hookups", "playboy", "penthouse", "hustler",
            "kink", "kinky", "vibrator", "jav", "ecchi", "doujin", "doujinshi"));

    /** Lower-case, trim, drop one trailing dot. */
    public static String canonical(String s) {
        if (s == null) return "";
        s = s.trim().toLowerCase(Locale.ROOT);
        if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        return s;
    }

    /** Port of the Windows validate_domain: returns a clean host or "". */
    public static String validateDomain(String value) {
        if (value == null) return "";
        String text = value.trim().toLowerCase(Locale.ROOT);
        if (text.isEmpty() || text.length() > 2048) return "";
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (Character.isWhitespace(ch) || ch < 32 || ch == 127) return "";
        }
        String host;
        if (text.contains("://")) {
            try {
                java.net.URI u = new java.net.URI(text);
                String scheme = u.getScheme();
                if (scheme == null || !(scheme.equals("http") || scheme.equals("https"))) return "";
                if (u.getUserInfo() != null) return "";
                host = u.getHost();
                if (host == null) return "";
                host = host.toLowerCase(Locale.ROOT);
            } catch (Exception e) {
                return "";
            }
        } else {
            host = text.split("/", 2)[0].split(":", 2)[0];
        }
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (host.startsWith("www.")) host = host.substring(4);
        if (host.isEmpty() || host.length() > 253) return "";
        if (host.equals("localhost") || host.matches("[0-9.]+") || host.contains(":")) return "";
        String[] labels = host.split("\\.", -1);
        if (labels.length < 2) return "";
        for (String lbl : labels) {
            if (!lbl.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")) return "";
        }
        return host;
    }

    /** Clean a list entry from the website (may be a URL, may start with *. or www.). */
    public static String normalizeEntry(String value) {
        if (value == null) return "";
        String t = value.trim().toLowerCase(Locale.ROOT);
        if (t.startsWith("*.")) t = t.substring(2);
        String d = validateDomain(t);
        if (!d.isEmpty()) return d;
        // IDN fallback
        try {
            String a = IDN.toASCII(t);
            return validateDomain(a);
        } catch (Exception e) {
            return "";
        }
    }

    public static List<String> normalizeList(Collection<String> in) {
        List<String> out = new ArrayList<String>();
        if (in == null) return out;
        for (String s : in) {
            String d = normalizeEntry(s);
            if (!d.isEmpty() && !out.contains(d)) out.add(d);
        }
        return out;
    }

    /** True if host equals entry or is a subdomain of entry. */
    public static boolean matches(String host, String entry) {
        String h = canonical(host);
        String e = normalizeEntry(entry);
        if (e.isEmpty()) e = canonical(entry);
        if (e.startsWith("*.")) e = e.substring(2);
        if (e.startsWith("www.")) e = e.substring(4);
        if (h.isEmpty() || e.isEmpty()) return false;
        return h.equals(e) || h.endsWith("." + e);
    }

    public static boolean inList(String host, Collection<String> list) {
        if (list == null) return false;
        for (String e : list) if (matches(host, e)) return true;
        return false;
    }

    /** Port of Windows check_adult_heuristic. Returns the rule that matched, or "" if not adult. */
    public static String adultHeuristic(String host) {
        String clean = validateDomain(host);
        if (clean.isEmpty()) return "";
        for (String safe : SAFE_HEURISTIC_TLDS) if (clean.endsWith(safe)) return "";
        if (SAFE_HEURISTIC_DOMAINS.contains(clean)) return "";
        for (String d : SAFE_HEURISTIC_DOMAINS) if (clean.endsWith("." + d)) return "";
        String[] parts = clean.split("\\.", -1);
        if (parts.length < 2) return "";
        String tld = parts[parts.length - 1];
        if (ADULT_TLDS.contains(tld)) return "tld:." + tld;
        for (int i = 0; i < parts.length - 1; i++) {
            String label = parts[i];
            for (String sub : label.split("[-_]+", -1)) {
                String tok = sub.replaceAll("^[0-9]+", "").replaceAll("[0-9]+$", "");
                if (!tok.isEmpty() && ADULT_EXACT_TOKENS.contains(tok)) return "token:" + tok;
            }
            for (String kw : ADULT_SUBSTRING_KEYWORDS) if (label.contains(kw)) return "keyword:" + kw;
        }
        return "";
    }

    /**
     * Full decision for a queried name while protection is filtering.
     * allowed beats everything, including the parent's blocked list and the heuristic.
     */
    public static boolean shouldBlock(String host, Collection<String> blocked, Collection<String> allowed) {
        String h = canonical(host);
        if (h.isEmpty()) return false;
        if (inList(h, allowed)) return false;
        if (inList(h, DOH_DISCOVERY)) return true;
        if (inList(h, blocked)) return true;
        if (inList(h, DEFAULT_SITES)) return true;
        return !adultHeuristic(h).isEmpty();
    }

    /** True when the name is on the parent's allowed list (then it is resolved without family DNS). */
    public static boolean isAllowed(String host, Collection<String> allowed) {
        return inList(canonical(host), allowed);
    }
}
