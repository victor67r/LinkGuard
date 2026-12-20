
package com.linkguard.backend.service.analysis;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UnicodeAnalysisServiceTest {

    private UnicodeAnalysisService service;

    @BeforeEach
    void setUp() {
        service = new UnicodeAnalysisService();
    }

    @Test
    void shouldAnalyzeNormalLatinDomain() {

        var result = service.analyze("https://google.com");

        assertTrue(result.hasLatin());
        assertFalse(result.hasCyrillic());
        assertFalse(result.hasGreek());
        assertFalse(result.mixedScripts());
    }

    @Test
    void shouldDetectCyrillicCharacters() {

        var result = service.analyze("https://раypal.com");

        assertTrue(result.hasCyrillic());
        assertTrue(result.mixedScripts());
    }

    @Test
    void shouldDetectGreekCharacters() {

        var result = service.analyze("https://αpple.com");

        assertTrue(result.hasGreek());
        assertTrue(result.mixedScripts());
    }

    @Test
    void shouldDetectPunycode() {

        var result = service.analyze("https://xn--pple-43d.com");

        assertTrue(result.usesPunycode());
    }

    @Test
    void shouldRejectEmptyUrl() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze("")
        );
    }

    @Test
    void shouldRejectNullUrl() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze(null)
        );
    }

    @Test
    void shouldRejectUrlWithMisleadingGoogleCredentials() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze(
                        "https://google.com@malicious.com"
                )
        );
    }

    @Test
    void shouldRejectUrlWithMisleadingPaypalCredentials() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze(
                        "https://paypal.com@fake-domain.com"
                )
        );
    }
}
