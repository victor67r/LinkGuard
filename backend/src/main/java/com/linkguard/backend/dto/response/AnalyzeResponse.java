
package com.linkguard.backend.dto.response;

import java.util.List;

public record AnalyzeResponse(
        int score,
        String level,
        List<String> reasons,

        // Información del dominio
        String domain,

        // Información Unicode
        String unicodeDomain,
        String asciiDomain,
        boolean mixedScripts,
        boolean hasConfusableCharacters,
        boolean usesPunycode,

        // Información de la estructura de la URL
        String path,
        String query,
        boolean hasSuspiciousPath,
        boolean hasSuspiciousParameters,
        boolean hasExternalRedirect,
        boolean hasEncodedTraversal,
        List<String> structureReasons
) {}
