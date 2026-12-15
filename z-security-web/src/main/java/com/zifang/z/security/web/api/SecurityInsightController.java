package com.zifang.z.security.web.api;

import com.zifang.z.security.core.insight.SecurityInsightService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 安全事件数据计算端点（z-etl 联动面）。
 *
 * <p>请求体 {@code {"events":[{"scene":"CONTRACT_EXPORT","level":"L3","status":"BLOCKED"}]}}
 * ⇒ 返回按「场景 × 级别」汇总的事件 / 拦截 / 脱敏计数（计算由 z-etl 管道完成）。
 *
 * @author zifang
 */
@RestController
@RequestMapping("/z-team/api/biz/security/insights")
public class SecurityInsightController {

    private final ObjectProvider<SecurityInsightService> insightProvider;

    /**
     * 构造。
     *
     * @param insightProvider 数据计算服务提供者
     */
    public SecurityInsightController(ObjectProvider<SecurityInsightService> insightProvider) {
        this.insightProvider = insightProvider;
    }

    /**
     * 按场景 × 级别汇总安全事件。
     *
     * @param request 请求体（events 数组）
     * @return 汇总视图
     */
    @PostMapping("/summary")
    public ResponseEntity<Map<String, Object>> summary(@RequestBody(required = false) Map<String, Object> request) {
        SecurityInsightService service = insightProvider.getIfAvailable();
        if (service == null) {
            return ResponseEntity.status(503).body(error("数据计算服务未装配"));
        }
        Object events = request == null ? null : request.get("events");
        if (!(events instanceof List)) {
            return ResponseEntity.badRequest().body(error("events 必须是数组"));
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (Object item : (List<?>) events) {
            if (!(item instanceof Map)) {
                return ResponseEntity.badRequest().body(error("events 的每一项必须是对象"));
            }
            Map<String, Object> row = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) item).entrySet()) {
                row.put(String.valueOf(entry.getKey()), entry.getValue());
            }
            rows.add(row);
        }
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ok", true);
            body.putAll(service.overview(rows));
            return ResponseEntity.ok(body);
        } catch (IllegalStateException e) {
            return ResponseEntity.badRequest().body(error(e.getMessage()));
        }
    }

    private static Map<String, Object> error(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", message);
        return body;
    }
}
