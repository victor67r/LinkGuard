
package com.linkguard.backend.service.analysis;

import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

@Service
public class UrlValidationService {

    public boolean isValidUrl(String url) {

        if (url == null || url.isBlank()) {
            return false;
        }

        try {
            URI uri = new URI(url.trim());

            String scheme = uri.getScheme();

            if (scheme == null) {
                return false;
            }

            scheme = scheme.toLowerCase(Locale.ROOT);

            if (!scheme.equals("http") && !scheme.equals("https")) {
                return false;
            }

            String host = uri.getHost();

            return host != null && !host.isBlank();

        } catch (URISyntaxException exception) {
            return false;
        }
    }

    public String extractDomain(String url) {

        if (!isValidUrl(url)) {
            throw new IllegalArgumentException("La URL proporcionada no es válida");
        }

        URI uri = URI.create(url.trim());

        return uri.getHost().toLowerCase(Locale.ROOT);
    }
}
