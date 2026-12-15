package com.zifang.z.security.core.insight;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.zifang.z.etl.core.operator.SinkOperators;
import com.zifang.z.etl.core.pipeline.PipelineParser;
import com.zifang.z.etl.core.runtime.HeapStateBackend;
import com.zifang.z.etl.core.runtime.Operator;
import com.zifang.z.etl.core.runtime.PipelineExecutor;
import com.zifang.z.etl.core.spi.MapDataSourceProvider;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 安全事件的数据计算（数据计算**交给 z-etl**，本类只做安全口径的输入归一与结果整形）。
 *
 * <p>计算管道（z-etl 的 DAG）：
 * <pre>
 *   inline.source ──▶ aggregate(keyBy=[scene, level]) ──▶ collect.sink
 *        events / blocked / masked 三个指标随聚合产出
 * </pre>
 * 依据：z-etl 的 {@code aggregate} 是键控滚动累计（每条输入发一次）⇒ 同一键的最后一行才是最终值，
 * 本类按 {@code (scene, level)} 取末行后再输出。
 *
 * @author zifang
 */
public class SecurityInsightService {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /**
     * 按「场景 × 级别」汇总安全事件。
     *
     * @param events 事件行（{@code scene} / {@code level}（L1..L4 或 1..4）/ {@code status} 或 {@code blocked}/{@code masked}）
     * @return 汇总行（scene, level, levelCode, events, blocked, masked）
     */
    public List<Map<String, Object>> summarize(List<Map<String, Object>> events) {
        List<Map<String, Object>> rows = normalize(events);
        if (rows.isEmpty()) {
            return new ArrayList<>();
        }
        try {
            String yaml = buildPipeline(rows);
            Map<String, Operator> captured = new LinkedHashMap<>();
            new PipelineExecutor(new MapDataSourceProvider(), new HeapStateBackend())
                    .execute(PipelineParser.parse(yaml), captured);
            SinkOperators.CollectSink sink = (SinkOperators.CollectSink) captured.get("out");
            List<Map<String, Object>> raw = sink.rows();
            // aggregate 是滚动累计 ⇒ 每个键的最后一行才是最终值
            Map<String, Map<String, Object>> lastByKey = new LinkedHashMap<>();
            for (Map<String, Object> row : raw) {
                lastByKey.put(row.get("scene") + "|" + row.get("level"), row);
            }
            List<Map<String, Object>> summary = new ArrayList<>();
            for (Map<String, Object> row : lastByKey.values()) {
                int level = toInt(row.get("level"));
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("scene", String.valueOf(row.get("scene")));
                item.put("level", level);
                item.put("levelCode", level <= 0 ? "NONE" : "L" + level);
                item.put("events", toLong(row.get("events")));
                item.put("blocked", toLong(row.get("blocked")));
                item.put("masked", toLong(row.get("masked")));
                summary.add(item);
            }
            summary.sort(Comparator.<Map<String, Object>, String>comparing(m -> String.valueOf(m.get("scene")))
                    .thenComparing(m -> (Integer) m.get("level"), Comparator.reverseOrder()));
            return summary;
        } catch (Exception e) {
            throw new IllegalStateException("安全事件数据计算失败：" + e.getMessage(), e);
        }
    }

    /**
     * 汇总视图（总计 + 分级分布 + 明细行）。
     *
     * @param events 事件行
     * @return 视图
     */
    public Map<String, Object> overview(List<Map<String, Object>> events) {
        List<Map<String, Object>> rows = summarize(events);
        long total = 0;
        long blocked = 0;
        long masked = 0;
        Map<String, Long> byLevel = new LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            long eventsCount = toLong(row.get("events"));
            total += eventsCount;
            blocked += toLong(row.get("blocked"));
            masked += toLong(row.get("masked"));
            byLevel.merge(String.valueOf(row.get("levelCode")), eventsCount, Long::sum);
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("events", total);
        view.put("blocked", blocked);
        view.put("masked", masked);
        view.put("byLevel", byLevel);
        view.put("rows", rows);
        return view;
    }

    private static List<Map<String, Object>> normalize(List<Map<String, Object>> events) {
        List<Map<String, Object>> rows = new ArrayList<>();
        if (events == null) {
            return rows;
        }
        for (Map<String, Object> event : events) {
            if (event == null) {
                continue;
            }
            Object scene = event.get("scene");
            String sceneText = scene == null || String.valueOf(scene).isBlank() ? "UNKNOWN" : String.valueOf(scene);
            String status = event.get("status") == null ? "" : String.valueOf(event.get("status"));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("scene", sceneText);
            row.put("level", levelRank(event.get("level")));
            row.put("blocked", truthy(event.get("blocked")) || "BLOCKED".equalsIgnoreCase(status) ? 1 : 0);
            row.put("masked", truthy(event.get("masked")) || "MASKED".equalsIgnoreCase(status) ? 1 : 0);
            rows.add(row);
        }
        return rows;
    }

    private static String buildPipeline(List<Map<String, Object>> rows) throws Exception {
        String json = MAPPER.writeValueAsString(rows);
        return "name: security-event-summary\n"
                + "nodes:\n"
                + "  - id: src\n"
                + "    type: inline.source\n"
                + "    config:\n"
                + "      rows: " + json + "\n"
                + "  - id: agg\n"
                + "    type: aggregate\n"
                + "    config:\n"
                + "      keyBy: [scene, level]\n"
                + "      aggregates:\n"
                + "        - {fn: COUNT, column: \"*\", alias: events}\n"
                + "        - {fn: SUM, column: blocked, alias: blocked}\n"
                + "        - {fn: SUM, column: masked, alias: masked}\n"
                + "  - id: out\n"
                + "    type: collect.sink\n"
                + "edges:\n"
                + "  - {from: src, to: agg}\n"
                + "  - {from: agg, to: out}\n";
    }

    private static int levelRank(Object level) {
        if (level == null) {
            return 0;
        }
        if (level instanceof Number) {
            return Math.max(0, Math.min(4, ((Number) level).intValue()));
        }
        String text = String.valueOf(level).trim().toUpperCase();
        if (text.isEmpty()) {
            return 0;
        }
        char last = text.charAt(text.length() - 1);
        if (last >= '1' && last <= '4') {
            return last - '0';
        }
        return 0;
    }

    private static boolean truthy(Object value) {
        if (value == null) {
            return false;
        }
        if (value instanceof Boolean) {
            return (Boolean) value;
        }
        if (value instanceof Number) {
            return ((Number) value).intValue() != 0;
        }
        String text = String.valueOf(value).trim();
        return "true".equalsIgnoreCase(text) || "1".equals(text) || "yes".equalsIgnoreCase(text);
    }

    private static long toLong(Object value) {
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        if (value == null) {
            return 0L;
        }
        try {
            return Long.parseLong(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return 0L;
        }
    }

    private static int toInt(Object value) {
        return (int) toLong(value);
    }
}
