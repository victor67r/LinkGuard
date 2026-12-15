
package com.linkguard.backend.service.analysis;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DomainAnalysisServiceTest {

    private DomainAnalysisService service;

    @BeforeEach
    void setUp() {
        service = new DomainAnalysisService();
    }

    @Test
    void shouldAcceptNormalDomain() {

        var result = service.analyze("https://example.com");

        assertEquals("example.com", result.domain());
        assertFalse(result.isIpAddress());
        assertFalse(result.hasManySubdomains());
        assertFalse(result.hasManyHyphens());
        assertFalse(result.hasSuspiciousKeywords());
        assertTrue(result.suspiciousReasons().isEmpty());
        assertFalse(result.suspicious());
    }

    @Test
    void shouldDetectIpAddress() {

        var result = service.analyze("http://192.168.1.1");

        assertTrue(result.isIpAddress());
        assertTrue(result.suspicious());
    }

    @Test
    void shouldDetectManySubdomains() {

        var result = service.analyze(
                "https://login.account.verify.secure.example.com"
        );

        assertTrue(result.hasManySubdomains());
    }

    @Test
    void shouldDetectManyHyphens() {

        var result = service.analyze(
                "https://my-secure-login-account.com"
        );

        assertTrue(result.hasManyHyphens());
    }

    @Test
    void shouldDetectSuspiciousKeywords() {

        var result = service.analyze(
                "https://login-example.com"
        );

        assertTrue(result.hasSuspiciousKeywords());
        assertTrue(result.suspicious());
    }

    @Test
    void shouldDetectKnownBrandInDomain() {

        var result = service.analyze(
                "https://paypal-security-check.com"
        );

        assertTrue(result.impersonatedBrands().contains("paypal"));
        assertTrue(result.suspicious());
    }

    @Test
    void shouldNotFlagOfficialBrandDomainAsImpersonation() {

        var result = service.analyze(
                "https://paypal.com"
        );

        assertFalse(result.impersonatedBrands().contains("paypal"));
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
