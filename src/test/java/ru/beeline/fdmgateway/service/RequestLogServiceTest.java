/*
 * Copyright (c) 2024 PJSC VimpelCom
 */

package ru.beeline.fdmgateway.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.logstash.logback.encoder.LogstashEncoder;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;

import java.util.Map;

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

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 42, null, request, "{\"name\":\"x\"}"));

        assertThat(record.get("type").asText()).isEqualTo("User");
        assertThat(record.get("id").isInt()).isTrue();
        assertThat(record.get("id").asInt()).isEqualTo(42);
        assertThat(record.has("alias")).isFalse();
        assertThat(record.get("method").asText())
                .isEqualTo("POST /api/v1/products/BC-000123/patterns?branch=main&limit=10");
        assertThat(record.get("body").asText()).isEqualTo("{\"name\":\"x\"}");
    }

    @Test
    void productRecordHasNumericIdAndAliasInThisOrder() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/user/product").build();

        String json = objectMapper.writeValueAsString(
                service.recordOf(RequestLogService.TYPE_PRODUCT, 7, "BC-000123", request, null));

        assertThat(json).isEqualTo("{\"type\":\"Product\",\"id\":7,\"alias\":\"BC-000123\","
                + "\"method\":\"GET /api/v1/user/product\",\"headers\":{\"X-Agent\":null},\"body\":null}");
    }

    @Test
    void productWithoutAliasKeepsNumericIdAndHasNoAlias() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/user/product").build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_PRODUCT, 7, null, request, null));

        assertThat(record.get("id").asInt()).isEqualTo(7);
        assertThat(record.has("alias")).isFalse();
    }

    @Test
    void productRequestLogLineHasNumericIdAliasAndXAgent() throws Exception {
        LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
        Logger requestLogger = context.getLogger("ru.beeline.fdmgateway.requests");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        requestLogger.addAppender(appender);
        LogstashEncoder encoder = new LogstashEncoder();
        encoder.setContext(context);
        encoder.start();
        try {
            MockServerHttpRequest request = MockServerHttpRequest
                    .post("/ff/api/v1/run-all-workspace?app=SCAD&branch=main")
                    .header("X-Agent", "varp-desktop-2.1.5")
                    .build();

            service.logProduct(request, 7, "SCAD", null);

            JsonNode line = objectMapper.readTree(encoder.encode(appender.list.get(0)));
            assertThat(line.get("type").asText()).isEqualTo("Product");
            assertThat(line.get("id").isInt()).isTrue();
            assertThat(line.get("id").asInt()).isEqualTo(7);
            assertThat(line.get("alias").asText()).isEqualTo("SCAD");
            assertThat(line.get("headers").get("X-Agent").asText()).isEqualTo("varp-desktop-2.1.5");
            assertThat(line.get("message").asText()).isEqualTo("Product POST /ff/api/v1/run-all-workspace?app=SCAD&branch=main");
        } finally {
            requestLogger.detachAppender(appender);
            encoder.stop();
        }
    }

    @Test
    void xAgentHeaderIsWritten() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/user/product")
                .header("x-agent", "claude-code/2.1")
                .header("Authorization", "Bearer secret")
                .build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 1, null, request, null));

        assertThat(record.get("headers").get("X-Agent").asText()).isEqualTo("claude-code/2.1");
        assertThat(record.get("headers").size()).isEqualTo(1);
    }

    @Test
    void requestLogLineIsJsonWithRecordFieldsAtTopLevel() throws Exception {
        LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
        Logger requestLogger = context.getLogger("ru.beeline.fdmgateway.requests");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        requestLogger.addAppender(appender);
        LogstashEncoder encoder = new LogstashEncoder();
        encoder.setContext(context);
        encoder.start();
        try {
            MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/user/product")
                    .header("X-Agent", "dashboard")
                    .build();

            service.logUser(request, 42, null);

            JsonNode line = objectMapper.readTree(encoder.encode(appender.list.get(0)));
            assertThat(line.get("type").asText()).isEqualTo("User");
            assertThat(line.get("id").asInt()).isEqualTo(42);
            assertThat(line.get("method").asText()).isEqualTo("GET /api/v1/user/product");
            assertThat(line.get("headers").get("X-Agent").asText()).isEqualTo("dashboard");
            assertThat(line.get("message").asText()).isEqualTo("User GET /api/v1/user/product");
            assertThat(line.has("@timestamp")).isTrue();
        } finally {
            requestLogger.detachAppender(appender);
            encoder.stop();
        }
    }

    @Test
    void mcpRequestHasNullId() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.get("/api/v1/product/BC-1/info").build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_MCP, null, null, request, null));

        assertThat(record.get("type").asText()).isEqualTo("MCP");
        assertThat(record.get("id").isNull()).isTrue();
    }

    @Test
    void sensitiveQueryParametersAreMasked() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest
                .get("/api/v1/data?token=abc&apiKey=key1&api_secret=s&password=p&name=n")
                .build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 1, null, request, null));

        assertThat(record.get("method").asText())
                .isEqualTo("GET /api/v1/data?token=***&apiKey=***&api_secret=***&password=***&name=n");
    }

    @Test
    void cyrillicPathAndQueryAreDecoded() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest
                .get("/api/v1/search/{uid}?text={text}", "РБС", "оплата картой")
                .build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 1, null, request, null));

        assertThat(record.get("method").asText()).isEqualTo("GET /api/v1/search/РБС?text=оплата картой");
    }

    @Test
    void emptyBodyIsWrittenAsNull() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/x").build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 1, null, request, ""));

        assertThat(record.get("body").isNull()).isTrue();
    }

    @Test
    void longBodyIsTruncated() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/x")
                .contentType(MediaType.TEXT_PLAIN)
                .build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 1, null, request,
                "0123456789012345678901234567890123456789"));

        assertThat(record.get("body").asText())
                .isEqualTo("01234567890123456789…<обрезано, всего 40 символов>");
    }

    @Test
    void binaryBodyIsReplacedWithContentTypeAndSize() throws Exception {
        MockServerHttpRequest request = MockServerHttpRequest.post("/api/v1/documents")
                .contentType(MediaType.MULTIPART_FORM_DATA)
                .build();

        JsonNode record = read(service.recordOf(RequestLogService.TYPE_USER, 1, null, request, "--boundary\r\nfile"));

        assertThat(record.get("body").asText()).isEqualTo("<multipart/form-data, 16 байт>");
    }

    private JsonNode read(Map<String, Object> record) {
        return objectMapper.valueToTree(record);
    }
}
