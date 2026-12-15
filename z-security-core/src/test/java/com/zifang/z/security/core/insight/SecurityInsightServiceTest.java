package com.zifang.z.security.core.insight;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 安全事件数据计算（z-etl 聚合管道）验收。
 *
 * @author zifang
 */
class SecurityInsightServiceTest {

    private final SecurityInsightService service = new SecurityInsightService();

    private static Map<String, Object> event(String scene, Object level, String status) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("scene", scene);
        row.put("level", level);
        row.put("status", status);
        return row;
    }

    @Test
    @DisplayName("按场景 × 级别汇总：事件数 / 拦截数 / 脱敏数由 z-etl 管道算出")
    void summarizeBySceneAndLevel() {
        List<Map<String, Object>> events = new ArrayList<>();
        events.add(event("CONTRACT_EXPORT", "L3", "BLOCKED"));
        events.add(event("CONTRACT_EXPORT", "L3", "BLOCKED"));
        events.add(event("CONTRACT_EXPORT", "L2", "MASKED"));
        events.add(event("CONTRACT_VIEW", 2, "MASKED"));

        List<Map<String, Object>> rows = service.summarize(events);

        assertEquals(3, rows.size(), "三个 场景×级别 分组：" + rows);
        assertEquals("CONTRACT_EXPORT", rows.get(0).get("scene"));
        assertEquals(3, rows.get(0).get("level"));
        assertEquals("L3", rows.get(0).get("levelCode"));
        assertEquals(2L, rows.get(0).get("events"));
        assertEquals(2L, rows.get(0).get("blocked"));
        assertEquals(0L, rows.get(0).get("masked"));

        assertEquals("CONTRACT_EXPORT", rows.get(1).get("scene"));
        assertEquals(2, rows.get(1).get("level"));
        assertEquals(1L, rows.get(1).get("events"));
        assertEquals(0L, rows.get(1).get("blocked"));
        assertEquals(1L, rows.get(1).get("masked"));

        assertEquals("CONTRACT_VIEW", rows.get(2).get("scene"));
        assertEquals("L2", rows.get(2).get("levelCode"));
    }

    @Test
    @DisplayName("overview：总计 / 拦截 / 脱敏 / 分级分布")
    void overview() {
        List<Map<String, Object>> events = new ArrayList<>();
        events.add(event("CONTRACT_EXPORT", "L3", "BLOCKED"));
        events.add(event("CONTRACT_EXPORT", "L2", "MASKED"));
        events.add(event("CONTRACT_VIEW", "L2", "MASKED"));
        events.add(event("CONTRACT_VIEW", "L1", "PASS"));

        Map<String, Object> view = service.overview(events);

        assertEquals(4L, view.get("events"));
        assertEquals(1L, view.get("blocked"));
        assertEquals(2L, view.get("masked"));
        @SuppressWarnings("unchecked")
        Map<String, Long> byLevel = (Map<String, Long>) view.get("byLevel");
        assertEquals(1L, byLevel.get("L3"));
        assertEquals(2L, byLevel.get("L2"));
        assertEquals(1L, byLevel.get("L1"));
        assertEquals(4, ((List<?>) view.get("rows")).size(), "四个 场景×级别 分组");
    }

    @Test
    @DisplayName("空事件 ⇒ 空汇总，不炸")
    void emptyEvents() {
        assertTrue(service.summarize(new ArrayList<>()).isEmpty());
        assertEquals(0L, service.overview(new ArrayList<>()).get("events"));
        assertTrue(service.summarize(null).isEmpty());
    }

    @Test
    @DisplayName("场景缺省归 UNKNOWN、级别缺省归 NONE")
    void unknownSceneOrLevel() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("status", "PASS");
        List<Map<String, Object>> events = new ArrayList<>();
        events.add(row);

        List<Map<String, Object>> summary = service.summarize(events);
        assertEquals(1, summary.size());
        assertEquals("UNKNOWN", summary.get(0).get("scene"));
        assertEquals("NONE", summary.get(0).get("levelCode"));
        assertEquals(0, summary.get(0).get("level"));
    }
}
