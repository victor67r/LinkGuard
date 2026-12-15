
package com.linkguard.backend.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AnalyzeRequest(

        @NotBlank(message = "La URL no puede estar vacía")
        @Size(max = 2048, message = "La URL no puede superar los 2048 caracteres")
        String url

) {}
