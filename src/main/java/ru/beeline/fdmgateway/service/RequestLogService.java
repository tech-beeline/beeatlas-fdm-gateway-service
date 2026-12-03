/*
 * Copyright (c) 2024 PJSC VimpelCom
 */

package ru.beeline.fdmgateway.service;

import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static net.logstash.logback.marker.Markers.appendEntries;

@Slf4j
@Service
public class RequestLogService {

    public static final String TYPE_USER = "User";
    public static final String TYPE_PRODUCT = "Product";
    public static final String TYPE_SERVICE = "Service";
    public static final String TYPE_MCP = "MCP";

    // Пишется в stdout JSON-строкой (LogstashEncoder, см. logback-spring.xml), поля записи — на верхнем уровне
    private static final Logger REQUEST_LOG = LoggerFactory.getLogger("ru.beeline.fdmgateway.requests");
    private static final List<String> LOGGED_HEADERS = List.of("X-Agent");
    private static final Pattern SENSITIVE_PARAMETER =
            Pattern.compile("(?i).*(token|secret|password|passwd|api[-_]?key|authorization|signature).*");
    private static final String MASK = "***";

    private final int bodyMaxLength;

    public RequestLogService(@Value("${app.request-log.body-max-length:10000}") int bodyMaxLength) {
        this.bodyMaxLength = bodyMaxLength;
    }

    public void logUser(ServerHttpRequest request, Integer userId, String body) {
        write(TYPE_USER, userId, null, request, body);
    }

    public void logProduct(ServerHttpRequest request, Integer productId, String alias, String body) {
        write(TYPE_PRODUCT, productId, alias, request, body);
    }

    public void logService(ServerHttpRequest request, Integer serviceId, String body) {
        write(TYPE_SERVICE, serviceId, null, request, body);
    }

    public void logMcp(ServerHttpRequest request, String body) {
        write(TYPE_MCP, null, null, request, body);
    }

    Map<String, Object> recordOf(String type, Integer id, String alias, ServerHttpRequest request, String body) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("type", type);
        record.put("id", id);
        if (alias != null) {
            record.put("alias", alias);
        }
        record.put("method", methodOf(request));
        record.put("headers", headersOf(request));
        record.put("body", bodyOf(request, body));
        return record;
    }

    private void write(String type, Integer id, String alias, ServerHttpRequest request, String body) {
        try {
            Map<String, Object> record = recordOf(type, id, alias, request, body);
            REQUEST_LOG.info(appendEntries(record), "{} {}", type, record.get("method"));
        } catch (Exception e) {
            log.warn("{} не удалось записать лог обращения, путь={}: {}",
                    request.getId(), request.getPath(), e.getMessage());
        }
    }

    private String methodOf(ServerHttpRequest request) {
        String query = queryOf(request.getURI().getRawQuery());
        String method = request.getMethod() == null ? "UNKNOWN" : request.getMethod().name();
        return method + " " + request.getURI().getPath() + (query == null ? "" : "?" + query);
    }

    private Map<String, String> headersOf(ServerHttpRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        LOGGED_HEADERS.forEach(name -> headers.put(name, request.getHeaders().getFirst(name)));
        return headers;
    }

    private String queryOf(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return null;
        }
        return Arrays.stream(rawQuery.split("&"))
                .map(this::parameterOf)
                .collect(Collectors.joining("&"));
    }

    private String parameterOf(String rawParameter) {
        int separator = rawParameter.indexOf('=');
        String name = decode(separator < 0 ? rawParameter : rawParameter.substring(0, separator));
        if (separator < 0) {
            return name;
        }
        String value = SENSITIVE_PARAMETER.matcher(name).matches()
                ? MASK : decode(rawParameter.substring(separator + 1));
        return name + "=" + value;
    }

    private String bodyOf(ServerHttpRequest request, String body) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        MediaType contentType = request.getHeaders().getContentType();
        if (contentType != null && !isText(contentType)) {
            return "<" + contentType.getType() + "/" + contentType.getSubtype() + ", "
                    + body.getBytes(StandardCharsets.UTF_8).length + " байт>";
        }
        if (body.length() > bodyMaxLength) {
            return body.substring(0, bodyMaxLength) + "…<обрезано, всего " + body.length() + " символов>";
        }
        return body;
    }

    private static boolean isText(MediaType contentType) {
        String subtype = contentType.getSubtype().toLowerCase();
        return "text".equalsIgnoreCase(contentType.getType())
                || subtype.contains("json")
                || subtype.contains("xml")
                || MediaType.APPLICATION_FORM_URLENCODED.isCompatibleWith(contentType);
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }
}
