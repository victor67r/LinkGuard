
package com.linkguard.backend.service.analysis;

import com.ibm.icu.text.SpoofChecker;
import org.springframework.stereotype.Service;

import java.net.IDN;
import java.net.URI;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

@Service
public class UnicodeAnalysisService {

    private final SpoofChecker spoofChecker;

    public UnicodeAnalysisService() {
        this.spoofChecker = new SpoofChecker.Builder()
                .setChecks(SpoofChecker.CONFUSABLE)
                .build();
    }

    public UnicodeAnalysisResult analyze(String url) {

        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException(
                    "La URL no puede estar vacía"
            );
        }

        URI uri;

        try {
            uri = new URI(url.trim());
        } catch (Exception exception) {
            throw new IllegalArgumentException(
                    "La URL no tiene un formato válido"
            );
        }

        String scheme = uri.getScheme();

        if (scheme == null
                || (!scheme.equalsIgnoreCase("http")
                && !scheme.equalsIgnoreCase("https"))) {
            throw new IllegalArgumentException(
                    "Solo se permiten URLs HTTP y HTTPS"
            );
        }

        String authority = uri.getRawAuthority();

        if (authority == null || authority.isBlank()) {
            throw new IllegalArgumentException(
                    "No se ha podido identificar el dominio"
            );
        }

        if (authority.contains("@")) {
            throw new IllegalArgumentException(
                    "La URL no puede contener credenciales"
            );
        }

        String host = authority;

        int portIndex = host.lastIndexOf(':');

        if (portIndex > -1) {
            String possiblePort = host.substring(portIndex + 1);

            if (possiblePort.matches("\\d+")) {
                host = host.substring(0, portIndex);
            }
        }

        if (host.isBlank() || host.startsWith("[")
                || host.contains(":")) {
            throw new IllegalArgumentException(
                    "El dominio proporcionado no es válido"
            );
        }

        String asciiDomain;
        String unicodeDomain;

        try {
            asciiDomain = IDN.toASCII(
                    host,
                    IDN.USE_STD3_ASCII_RULES
            ).toLowerCase(Locale.ROOT);

            unicodeDomain = IDN.toUnicode(asciiDomain)
                    .toLowerCase(Locale.ROOT);

        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "El dominio contiene caracteres no válidos"
            );
        }

        if (asciiDomain.isBlank()) {
            throw new IllegalArgumentException(
                    "No se ha podido identificar el dominio"
            );
        }

        Set<String> scripts = new HashSet<>();

        boolean hasCyrillic = false;
        boolean hasGreek = false;
        boolean hasLatin = false;

        for (int i = 0; i < unicodeDomain.length();) {

            int codePoint = unicodeDomain.codePointAt(i);
            i += Character.charCount(codePoint);

            Character.UnicodeScript script =
                    Character.UnicodeScript.of(codePoint);

            if (script == Character.UnicodeScript.LATIN) {
                hasLatin = true;
                scripts.add("LATIN");

            } else if (script == Character.UnicodeScript.CYRILLIC) {
                hasCyrillic = true;
                scripts.add("CYRILLIC");

            } else if (script == Character.UnicodeScript.GREEK) {
                hasGreek = true;
                scripts.add("GREEK");
            }
        }

        boolean mixedScripts = scripts.size() > 1;

        boolean hasConfusableCharacters =
                containsConfusableCharacters(unicodeDomain);

        boolean usesPunycode =
                asciiDomain.contains("xn--");

        return new UnicodeAnalysisResult(
                unicodeDomain,
                asciiDomain,
                hasLatin,
                hasCyrillic,
                hasGreek,
                mixedScripts,
                hasConfusableCharacters,
                usesPunycode,
                scripts
        );
    }

    private boolean containsConfusableCharacters(String domain) {

        for (int i = 0; i < domain.length();) {

            int codePoint = domain.codePointAt(i);
            i += Character.charCount(codePoint);

            // Solo examinamos caracteres no ASCII.
            if (codePoint > 127) {

                String character =
                        new String(Character.toChars(codePoint));

                String skeleton =
                        spoofChecker.getSkeleton(character);

                if (!skeleton.equals(character)) {
                    return true;
                }
            }
        }

        return false;
    }

    public record UnicodeAnalysisResult(
            String unicodeDomain,
            String asciiDomain,
            boolean hasLatin,
            boolean hasCyrillic,
            boolean hasGreek,
            boolean mixedScripts,
            boolean hasConfusableCharacters,
            boolean usesPunycode,
            Set<String> scripts
    ) {}
}
