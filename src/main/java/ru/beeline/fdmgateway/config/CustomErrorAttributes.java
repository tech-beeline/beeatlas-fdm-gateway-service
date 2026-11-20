package ru.beeline.fdmgateway.config;

import org.springframework.boot.web.error.ErrorAttributeOptions;
import org.springframework.boot.web.reactive.error.DefaultErrorAttributes;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

import static ru.beeline.fdmgateway.utils.Constants.INTERNAL_SERVER_ERROR_MESSAGE;
import static ru.beeline.fdmgateway.utils.Constants.RESOURCE_NOT_FOUND_MESSAGE;

@Component
public class CustomErrorAttributes extends DefaultErrorAttributes {

    @Override
    public Map<String, Object> getErrorAttributes(ServerRequest request, ErrorAttributeOptions options) {
        Map<String, Object> attrs = super.getErrorAttributes(request, options);
        Integer status = (Integer) attrs.get("status");
        if (status == null) {
            return attrs;
        }
        if (status == 404) {
            attrs.put("errorMessage", RESOURCE_NOT_FOUND_MESSAGE);
        } else if (status >= 500) {
            attrs.put("errorMessage", describe(getError(request)));
        }
        return attrs;
    }

    private String describe(Throwable error) {
        String message = error instanceof ResponseStatusException
                ? ((ResponseStatusException) error).getReason()
                : error.getMessage();
        return message == null || message.isBlank() ? INTERNAL_SERVER_ERROR_MESSAGE : message;
    }
}
