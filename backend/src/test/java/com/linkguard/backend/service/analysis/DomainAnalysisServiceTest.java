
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

    // -----------------------------------------
    // Validación de dominios
    // -----------------------------------------

    @Test
    void shouldAcceptNormalDomain() {
        var result = service.analyze("https://google.com");

        assertEquals("google.com", result.domain());
        assertFalse(result.suspicious());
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

    // -----------------------------------------
    // Detección de direcciones IP
    // -----------------------------------------

    @Test
    void shouldDetectIpAddress() {
        var result = service.analyze("http://192.168.1.1/login");

        assertTrue(result.isIpAddress());
        assertTrue(result.suspicious());
    }

    // -----------------------------------------
    // Análisis de subdominios
    // -----------------------------------------

    @Test
    void shouldDetectManySubdomains() {
        var result = service.analyze(
                "https://a.b.c.d.e.example.com"
        );

        assertTrue(result.hasManySubdomains());
    }

    // -----------------------------------------
    // Detección de guiones
    // -----------------------------------------

    @Test
    void shouldDetectManyHyphens() {
        var result = service.analyze(
                "https://my-fake-secure-login-example.com"
        );

        assertTrue(result.hasManyHyphens());
    }

    // -----------------------------------------
    // Palabras sospechosas
    // -----------------------------------------

    @Test
    void shouldDetectSuspiciousKeywords() {
        var result = service.analyze(
                "https://secure-login-example.com"
        );

        assertTrue(result.hasSuspiciousKeywords());
    }

    // -----------------------------------------
    // Detección de suplantación de marcas
    // -----------------------------------------

    @Test
    void shouldDetectKnownBrandInDomain() {
        var result = service.analyze(
                "https://paypal-login.com"
        );

        assertTrue(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldNotFlagOfficialBrandDomainAsImpersonation() {
        var result = service.analyze("https://paypal.com");

        assertFalse(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldDetectBrandCombinedWithHyphen() {
        var result = service.analyze(
                "https://paypal-security-check.com"
        );

        assertTrue(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldDetectBrandInSubdomain() {
        var result = service.analyze(
                "https://secure-paypal.example.com"
        );

        assertTrue(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldNotFlagBrandInsideAnotherWord() {
        var result = service.analyze(
                "https://notpaypal.com"
        );

        assertFalse(
                result.impersonatedBrands().contains("paypal")
        );
    }

    // -----------------------------------------
    // Análisis Unicode y Punycode
    // -----------------------------------------

    @Test
    void shouldAcceptUnicodeDomainAndConvertToPunycode() {
        var result = service.analyze(
                "https://españa.es"
        );

        assertEquals("xn--espaa-rta.es", result.domain());
    }

    @Test
    void shouldAcceptPunycodeDomain() {
        var result = service.analyze(
                "https://xn--espaa-rta.es"
        );

        assertEquals("xn--espaa-rta.es", result.domain());
    }

    @Test
    void shouldContinueAcceptingNormalDomains() {
        var result = service.analyze("https://google.com");

        assertEquals("google.com", result.domain());
        assertFalse(result.suspicious());
    }

    // -----------------------------------------
    // Public Suffix List (Guava)
    // -----------------------------------------

    @Test
    void shouldRecognizeCoUkDomain() {
        var result = service.analyze(
                "https://paypal.co.uk"
        );

        assertEquals("paypal.co.uk", result.domain());

        assertFalse(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldRecognizeComEsDomain() {
        var result = service.analyze(
                "https://paypal.com.es"
        );

        assertEquals("paypal.com.es", result.domain());

        assertFalse(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldDetectBrandInSubdomainWithCoUk() {
        var result = service.analyze(
                "https://secure-paypal.example.co.uk"
        );

        assertTrue(
                result.impersonatedBrands().contains("paypal")
        );
    }

    @Test
    void shouldNotFlagBrandInsideAnotherWordWithCoUk() {
        var result = service.analyze(
                "https://notpaypal.co.uk"
        );

        assertFalse(
                result.impersonatedBrands().contains("paypal")
        );
    }
}
