/*
 * Copyright (c) 2024 PJSC VimpelCom
 */

package ru.beeline.fdmgateway.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;

import static org.assertj.core.api.Assertions.assertThat;

class RequestLogServiceTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final RequestLogService service = new RequestLogService(20);

    @Test
    void userRequestIsWrittenWithMethodPathQueryAndBody() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest
                .post("/api/v1/products/{alias}/patterns?branch=main&limit=10", "BC-000123")
                .contentType(MediaType.APPLICATION_JSON)
                .build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_USER, "42", request, "{\"name\":\"x\"}"));

        assertThat(record.get("type").asText()).isEqualTo("User");
        assertThat(record.get("id").asText()).isEqualTo("42");
        assertThat(record.get("method").asText())
                .isEqualTo("POST /api/v1/products/BC-000123/patterns?branch=main&limit=10");
        assertThat(record.get("body").asText()).isEqualTo("{\"name\":\"x\"}");
    }

    @Test
    void recordHasOnlyTypeIdMethodAndBodyInThisOrder() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/user/product").build();

        String json = service.toJson(RequestLogService.TYPE_PRODUCT, "BC-000123", request, null);

        assertThat(json).isEqualTo(
                "{\"type\":\"Product\",\"id\":\"BC-000123\",\"method\":\"GET /api/v1/user/product\",\"body\":null}");
    }

    @Test
    void mcpRequestHasNullId() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/product/BC-1/info").build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_MCP, null, request, null));

        assertThat(record.get("type").asText()).isEqualTo("MCP");
        assertThat(record.get("id").isNull()).isTrue();
    }

    @Test
    void sensitiveQueryParametersAreMasked() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest
                .get("/api/v1/data?token=abc&apiKey=key1&api_secret=s&password=p&name=n")
                .build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_USER, "1", request, null));

        assertThat(record.get("method").asText())
                .isEqualTo("GET /api/v1/data?token=***&apiKey=***&api_secret=***&password=***&name=n");
    }

    @Test
    void cyrillicPathAndQueryAreDecoded() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest
                .get("/api/v1/search/{uid}?text={text}", "РБС", "оплата картой")
                .build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_USER, "1", request, null));

        assertThat(record.get("method").asText()).isEqualTo("GET /api/v1/search/РБС?text=оплата картой");
    }

    @Test
    void emptyBodyIsWrittenAsNull() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/x").build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_USER, "1", request, ""));

        assertThat(record.get("body").isNull()).isTrue();
    }

    @Test
    void longBodyIsTruncated() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/x")
                .contentType(MediaType.TEXT_PLAIN)
                .build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_USER, "1", request,
                "0123456789012345678901234567890123456789"));

        assertThat(record.get("body").asText())
                .isEqualTo("01234567890123456789…<обрезано, всего 40 символов>");
    }

    @Test
    void binaryBodyIsReplacedWithContentTypeAndSize() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/documents")
                .contentType(MediaType.MULTIPART_FORM_DATA)
                .build();

        JsonNode record = read(service.toJson(RequestLogService.TYPE_USER, "1", request, "--boundary\r\nfile"));

        assertThat(record.get("body").asText()).isEqualTo("<multipart/form-data, 16 байт>");
    }

    private JsonNode read(String json) throws Exception {
        return objectMapper.readTree(json);
    }
}
