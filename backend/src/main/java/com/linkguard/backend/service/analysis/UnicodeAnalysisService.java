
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
                .setChecks(
                        SpoofChecker.SINGLE_SCRIPT_CONFUSABLE
                                | SpoofChecker.MIXED_SCRIPT_CONFUSABLE
                                | SpoofChecker.WHOLE_SCRIPT_CONFUSABLE
                )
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

        String host = uri.getHost();

        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException(
                    "No se ha podido identificar el dominio"
            );
        }

        String unicodeDomain = IDN.toUnicode(host);
        String asciiDomain = IDN.toASCII(host);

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

        SpoofChecker.CheckResult checkResult =
                new SpoofChecker.CheckResult();

        boolean hasConfusableCharacters =
                spoofChecker.failsChecks(unicodeDomain, checkResult);

        boolean usesPunycode =
                asciiDomain.toLowerCase(Locale.ROOT).contains("xn--");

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
