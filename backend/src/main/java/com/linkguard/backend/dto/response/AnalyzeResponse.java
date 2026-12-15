
package com.linkguard.backend.dto.response;

import java.util.List;

public record AnalyzeResponse(
        int score,
        String level,
        List<String> reasons,
        String domain,
        String unicodeDomain,
        String asciiDomain,
        boolean mixedScripts,
        boolean hasConfusableCharacters,
        boolean usesPunycode
) {}
