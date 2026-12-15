
package com.linkguard.backend.service.analysis;

import com.linkguard.backend.service.analysis.RiskAnalysisService.RiskLevel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class RiskAnalysisServiceTest {

    private RiskAnalysisService service;

    @BeforeEach
    void setUp() {
        service = new RiskAnalysisService(
                new UnicodeAnalysisService(),
                new DomainAnalysisService()
        );
    }

    @Test
    void shouldReturnLowRiskForNormalUrl() {
        var result = service.analyze("https://google.com");

        assertEquals(0, result.score());
        assertEquals(RiskLevel.LOW, result.level());
        assertTrue(result.reasons().isEmpty());
    }

    @Test
    void shouldIncreaseRiskForIpAddress() {
        var result = service.analyze("http://192.168.1.1/login");

        assertTrue(result.score() > 0);
        assertFalse(result.reasons().isEmpty());
    }

    @Test
    void shouldIncreaseRiskForSuspiciousKeywords() {
        var result = service.analyze("https://secure-login-account.example.com");

        assertTrue(result.score() > 0);
        assertFalse(result.reasons().isEmpty());
    }

    @Test
    void shouldIncreaseRiskForImpersonatedBrand() {
        var result = service.analyze("https://paypal-login.example.com");

        assertTrue(result.score() > 0);
        assertFalse(result.reasons().isEmpty());
    }

    @Test
    void shouldIncludeUnicodeAndDomainAnalysis() {
        var result = service.analyze("https://google.com");

        assertNotNull(result.unicodeAnalysis());
        assertNotNull(result.domainAnalysis());
    }
}
