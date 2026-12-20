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
        var result = service.analyze(
                "https://example.com/inicio"
        );

        assertFalse(result.hasSuspiciousPath());
        assertFalse(result.hasSuspiciousParameters());
        assertFalse(result.hasExternalRedirect());
        assertFalse(result.hasEncodedTraversal());
        assertTrue(result.suspiciousReasons().isEmpty());
    }

    @Test
    void shouldDetectSuspiciousPath() {
        var result = service.analyze(
                "https://example.com/login/verify-account"
        );

        assertTrue(result.hasSuspiciousPath());
        assertFalse(result.suspiciousReasons().isEmpty());
    }

    @Test
    void shouldDetectSensitiveParameters() {
        var result = service.analyze(
                "https://example.com/page?password=123&token=abc"
        );

        assertTrue(result.hasSuspiciousParameters());
    }

    @Test
    void shouldDetectExternalRedirect() {
        var result = service.analyze(
                "https://example.com/login?redirect=https://malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectProtocolRelativeExternalRedirect() {
        var result = service.analyze(
                "https://example.com/login?next=//malicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldDetectEncodedDirectoryTraversal() {
        var result = service.analyze(
                "https://example.com/files/%2e%2e/admin"
        );

        assertTrue(result.hasEncodedTraversal());
    }

    @Test
    void shouldDetectMixedEncodedDirectoryTraversal() {
        var result = service.analyze(
                "https://example.com/files/.%2e/admin"
        );

        assertTrue(result.hasEncodedTraversal());
    }

    @Test
    void shouldNotDetectNormalEncodedSlashAsTraversal() {
        var result = service.analyze(
                "https://example.com/files/documento%2fpdf"
        );

        assertFalse(result.hasEncodedTraversal());
    }

    @Test
    void shouldDetectEncodedExternalRedirect() {
        var result = service.analyze(
                "https://example.com/page?redirect=https%3A%2F%2Fmalicious.com"
        );

        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldNotDetectRelativeRedirectAsExternal() {
        var result = service.analyze(
                "https://example.com/page?redirect=/inicio"
        );

        assertFalse(result.hasExternalRedirect());
    }

    @Test
    void shouldDecodeParameterNames() {
        var result = service.analyze(
                "https://example.com/page?%72edirect=https://malicious.com"
        );

        assertTrue(result.hasSuspiciousParameters());
        assertTrue(result.hasExternalRedirect());
    }

    @Test
    void shouldRejectInvalidUrl() {
        assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze("esto-no-es-una-url")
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
}