package ru.beeline.fdmgateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.web.error.ErrorAttributeOptions;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.reactive.function.server.HandlerStrategies;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class CustomErrorAttributesTest {

    private final CustomErrorAttributes errorAttributes = new CustomErrorAttributes();

    @Test
    void runtimeException_returns500WithExceptionMessage() {
        Map<String, Object> attrs = attributesFor(new IllegalStateException("Connection refused: mapic-host/10.0.0.1:443"));

        assertEquals(500, attrs.get("status"));
        assertEquals("Connection refused: mapic-host/10.0.0.1:443", attrs.get("errorMessage"));
    }

    @Test
    void exceptionWithoutMessage_returns500WithDefaultMessage() {
        Map<String, Object> attrs = attributesFor(new NullPointerException());

        assertEquals(500, attrs.get("status"));
        assertEquals("Внутренняя ошибка сервера", attrs.get("errorMessage"));
    }

    @Test
    void responseStatusException5xx_returnsReason() {
        Map<String, Object> attrs = attributesFor(
                new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "Response took longer than timeout: PT5S"));

        assertEquals(504, attrs.get("status"));
        assertEquals("Response took longer than timeout: PT5S", attrs.get("errorMessage"));
    }

    @Test
    void responseStatusException5xxWithoutReason_returnsDefaultMessage() {
        Map<String, Object> attrs = attributesFor(new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE));

        assertEquals(503, attrs.get("status"));
        assertEquals("Внутренняя ошибка сервера", attrs.get("errorMessage"));
    }

    @Test
    void notFound_returnsResourceNotFoundMessage() {
        Map<String, Object> attrs = attributesFor(new ResponseStatusException(HttpStatus.NOT_FOUND));

        assertEquals(404, attrs.get("status"));
        assertEquals("ресурс по данному пути не найден", attrs.get("errorMessage"));
    }

    @Test
    void otherClientError_hasNoErrorMessage() {
        Map<String, Object> attrs = attributesFor(new ResponseStatusException(HttpStatus.METHOD_NOT_ALLOWED));

        assertEquals(405, attrs.get("status"));
        assertFalse(attrs.containsKey("errorMessage"));
    }

    private Map<String, Object> attributesFor(Throwable error) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/v4/tc"));
        errorAttributes.storeErrorInformation(error, exchange);
        ServerRequest request = ServerRequest.create(exchange, HandlerStrategies.withDefaults().messageReaders());
        return errorAttributes.getErrorAttributes(request, ErrorAttributeOptions.defaults());
    }
}
