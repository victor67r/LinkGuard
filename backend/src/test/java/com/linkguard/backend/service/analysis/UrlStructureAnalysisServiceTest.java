
package com.linkguard.backend.service.analysis;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UrlStructureAnalysisServiceTest {

    private UrlStructureAnalysisService service;

    @BeforeEach
    void setUp() {
        service = new UrlStructureAnalysisService();
    }

    @Test
    void shouldAcceptNormalUrl() {

        var result = service.analyze("https://google.com");

        assertFalse(result.hasSuspiciousPath());
        assertFalse(result.hasSuspiciousParameters());
        assertFalse(result.hasExternalRedirect());
        assertFalse(result.hasEncodedTraversal());
    }

    @Test
    void shouldDetectSuspiciousPath() {

        var result = service.analyze("https://example.com/login");

        assertTrue(result.hasSuspiciousPath());
    }

    @Test
    void shouldDetectSensitiveParameters() {

        var result = service.analyze("https://example.com/?password=123456");

        assertTrue(result.hasSuspiciousParameters());
    }

    @Test
    void shouldDetectExternalRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=https://malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectProtocolRelativeExternalRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=//malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectEncodedDirectoryTraversal() {

        var result = service.analyze(
                "https://example.com/%2e%2e/admin"
        );

        assertTrue(result.hasEncodedTraversal());
    }

    @Test
    void shouldDetectMixedEncodedDirectoryTraversal() {

        var result = service.analyze(
                "https://example.com/%2e./admin"
        );

        assertTrue(result.hasEncodedTraversal());
    }

    @Test
    void shouldNotDetectNormalEncodedSlashAsTraversal() {

        var result = service.analyze(
                "https://example.com/folder%2Fpage"
        );

        assertFalse(result.hasEncodedTraversal());
    }

    @Test
    void shouldDetectEncodedExternalRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=https%3A%2F%2Fmalicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldNotDetectRelativeRedirectAsExternal() {

        var result = service.analyze(
                "https://example.com/?redirect=/account"
        );

        assertFalse(result.hasExternalRedirect());
    }

    @Test
    void shouldDecodeParameterNames() {

        var result = service.analyze(
                "https://example.com/?%70assword=123456"
        );

        assertTrue(result.hasSuspiciousParameters());
    }

    @Test
    void shouldRejectInvalidUrl() {

        assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze("not-a-url")
        );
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
    void shouldDetectDoubleEncodedExternalRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=https%253A%252F%252Fmalicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectDoubleEncodedProtocolRelativeRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=%252F%252Fmalicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldNotDetectInternalRelativeRedirectAsExternal() {

        var result = service.analyze(
                "https://example.com/?redirect=account/settings"
        );

        assertFalse(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectBackslashExternalRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=https:%5C%5Cmalicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldNotDetectNormalBackslashInRelativePathAsExternalRedirect() {

        var result = service.analyze(
                "https://example.com/?redirect=account%5Csettings"
        );

        assertFalse(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectExternalRedirectWithLeadingSpaces() {

        var result = service.analyze(
                "https://example.com/?redirect=%20%20https://malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectExternalRedirectWithEncodedTab() {

        var result = service.analyze(
                "https://example.com/?redirect=%09https://malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectExternalRedirectWithEncodedNewline() {

        var result = service.analyze(
                "https://example.com/?redirect=%0Ahttps://malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldNotDetectInternalRedirectWithLeadingSpaces() {

        var result = service.analyze(
                "https://example.com/?redirect=%20%20/account"
        );

        assertFalse(result.hasExternalRedirect());
    }
}
