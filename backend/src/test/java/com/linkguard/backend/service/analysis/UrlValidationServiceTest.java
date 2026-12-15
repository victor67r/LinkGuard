
package com.linkguard.backend.service.analysis;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UrlValidationServiceTest {

    private UrlValidationService urlValidationService;

    @BeforeEach
    void setUp() {
        urlValidationService = new UrlValidationService();
    }

    @Test
    void shouldAcceptValidHttpsUrl() {
        assertTrue(urlValidationService.isValidUrl("https://google.com"));
    }

    @Test
    void shouldAcceptValidHttpUrl() {
        assertTrue(urlValidationService.isValidUrl("http://example.org/login"));
    }

    @Test
    void shouldRejectFtpUrl() {
        assertFalse(urlValidationService.isValidUrl("ftp://example.com"));
    }

    @Test
    void shouldRejectInvalidUrl() {
        assertFalse(urlValidationService.isValidUrl("esto no es una url"));
    }

    @Test
    void shouldRejectEmptyUrl() {
        assertFalse(urlValidationService.isValidUrl(""));
    }

    @Test
    void shouldRejectNullUrl() {
        assertFalse(urlValidationService.isValidUrl(null));
    }

    @Test
    void shouldExtractDomain() {
        assertEquals(
                "google.com",
                urlValidationService.extractDomain("https://google.com/search")
        );
    }
}
