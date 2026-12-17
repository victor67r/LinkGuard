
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
                new DomainAnalysisService(),
                new UrlStructureAnalysisService()
        );
    }

    // -----------------------------------------
    // URLs normales
    // -----------------------------------------

    @Test
    void shouldReturnLowRiskForNormalUrl() {
        var result = service.analyze("https://google.com");

        assertEquals(0, result.score());
        assertEquals(RiskLevel.LOW, result.level());
        assertTrue(result.reasons().isEmpty());
    }

    // -----------------------------------------
    // Direcciones IP
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForIpAddress() {
        var result = service.analyze("http://192.168.1.1/login");

        assertTrue(result.score() > 0);
        assertFalse(result.reasons().isEmpty());
    }

    @Test
    void shouldReturnExactScoreForIpAddress() {
        var result = service.analyze("http://192.168.1.1/");

        assertEquals(25, result.score());
        assertEquals(RiskLevel.MEDIUM, result.level());
    }

    // -----------------------------------------
    // Palabras sospechosas en el dominio
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForSuspiciousKeywords() {
        var result = service.analyze(
                "https://secure-login-account.example.com"
        );

        assertTrue(result.score() > 0);
        assertFalse(result.reasons().isEmpty());
    }

    @Test
    void shouldAvoidDuplicatingSuspiciousKeywordScore() {
        var result = service.analyze(
                "https://secure-login-account.example.com"
        );

        assertEquals(12, result.score());
    }

    // -----------------------------------------
    // Suplantación de marcas
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForImpersonatedBrand() {
        var result = service.analyze(
                "https://paypal-login.example.com"
        );

        assertTrue(result.score() > 0);
        assertFalse(result.reasons().isEmpty());
    }

    @Test
    void shouldCalculateExactScoreForImpersonatedBrand() {
        var result = service.analyze(
                "https://paypal-login.example.com"
        );

        // 30 puntos por suplantación.
        // 12 puntos por palabras sospechosas en el dominio.
        assertEquals(42, result.score());
        assertEquals(RiskLevel.MEDIUM, result.level());
    }

    // -----------------------------------------
    // Combinación de señales
    // -----------------------------------------

    @Test
    void shouldCombineMultipleRiskSignals() {
        var result = service.analyze(
                "https://paypal-secure-login-verify.example.com"
        );

        // 30 puntos: suplantación.
        // 12 puntos: palabras sospechosas.
        // 8 puntos: tres guiones.
        // 10 puntos: ruta sospechosa (/).
        assertEquals(50, result.score());
        assertEquals(RiskLevel.HIGH, result.level());
        assertFalse(result.reasons().isEmpty());
    }

    // -----------------------------------------
    // Análisis Unicode y dominio
    // -----------------------------------------

    @Test
    void shouldIncludeUnicodeAndDomainAnalysis() {
        var result = service.analyze("https://google.com");

        assertNotNull(result.unicodeAnalysis());
        assertNotNull(result.domainAnalysis());
        assertNotNull(result.structureAnalysis());
    }

    // -----------------------------------------
    // Riesgo crítico
    // -----------------------------------------

    @Test
    void shouldReturnCriticalRiskForHighlySuspiciousUrl() {
        var result = service.analyze(
                "https://paypal-secure-login-verify-account-password-wallet-support.раypal.foo.bar.example.com"
        );

        assertEquals(RiskLevel.CRITICAL, result.level());
        assertTrue(result.score() >= 75);
    }

    // -----------------------------------------
    // Límite máximo de puntuación
    // -----------------------------------------

    @Test
    void shouldNeverExceedMaximumRiskScore() {
        var result = service.analyze(
                "https://paypal-secure-login-verify-account-password-wallet-support.раypal.foo.bar.example.com"
        );

        assertTrue(result.score() <= 100);
    }

    // -----------------------------------------
    // Análisis de la ruta
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForSuspiciousPath() {
        var result = service.analyze(
                "https://example.com/login/verify-account"
        );

        assertEquals(10, result.score());
        assertTrue(result.reasons().contains(
                "La ruta contiene palabras sospechosas"
        ));
    }

    // -----------------------------------------
    // Análisis de parámetros
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForSensitiveParameters() {
        var result = service.analyze(
                "https://example.com/page?password=123&token=abc"
        );

        assertEquals(10, result.score());
        assertTrue(result.reasons().contains(
                "La URL contiene parámetros sensibles"
        ));
    }

    // -----------------------------------------
    // Redirecciones externas
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForExternalRedirect() {
        var result = service.analyze(
                "https://example.com/login?redirect=https://malicious.com"
        );

        // 10 puntos: ruta sospechosa.
        // 10 puntos: parámetro sensible.
        // 25 puntos: redirección externa.
        assertEquals(45, result.score());
        assertEquals(RiskLevel.MEDIUM, result.level());
    }

    // -----------------------------------------
    // Recorrido de directorios codificado
    // -----------------------------------------

    @Test
    void shouldIncreaseRiskForEncodedDirectoryTraversal() {
        var result = service.analyze(
                "https://example.com/files/%2e%2e/admin"
        );

        assertEquals(20, result.score());
        assertTrue(result.reasons().contains(
                "La ruta contiene secuencias codificadas sospechosas"
        ));
    }

    // -----------------------------------------
    // Combinación de señales de URL
    // -----------------------------------------

    @Test
    void shouldCombinePathAndParameterSignals() {
        var result = service.analyze(
                "https://example.com/login?redirect=https://malicious.com"
        );

        assertEquals(45, result.score());
        assertEquals(RiskLevel.MEDIUM, result.level());
    }
}
