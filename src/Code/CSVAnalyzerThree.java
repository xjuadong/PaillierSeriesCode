package Code;

import java.io.*;
import java.util.*;
import java.nio.file.*;
import java.util.stream.Collectors;

/**
 * CSVAnalyzerThree - 独立的CSV结果分析工具（最终版）
 * 
 * 更新说明：
 * 1. DT-PKC已删除 benchmarkDistributedDecryption 和 benchmarkMultiKeySwitch 协议
 * 2. 仅分析MPV和SHED的协议级操作，DT-PKC仅作为算法级参照
 * 3. 所有报告明确标注DT-PKC无原始协议，仅测核心算法
 * 4. CSV文件路径更新为从子文件夹读取：MPV Data/、SHED Data/、DT-PKC Data/
 * 
 * 功能：读取三个评测类生成的CSV文件，生成审稿人要求的对比报告
 */

public class CSVAnalyzerThree {

    // ==================== 数据文件夹常量 ====================
    
    private static final String MPV_DATA_DIR = "MPV Data" + File.separator;
    private static final String SHED_DATA_DIR = "SHED Data" + File.separator;
    private static final String DTPKC_DATA_DIR = "DT-PKC Data" + File.separator;

    // ==================== 数据模型 ====================
    
    /** 算法结果（对应 Algorithm CSV） */
    public static class AlgorithmRecord {
        public String algorithmName;
        public int bitLength;
        public double meanTimeMs;
        public double stdDevMs;
        public double ciLow;
        public double ciHigh;
        public double cvPercent;
        public double bandwidthBits;

        public static AlgorithmRecord fromCSV(String line) {
            String[] parts = line.split(",");
            AlgorithmRecord r = new AlgorithmRecord();
            r.algorithmName = parts[0];
            r.bitLength = Integer.parseInt(parts[1]);
            r.meanTimeMs = Double.parseDouble(parts[2]);
            r.stdDevMs = Double.parseDouble(parts[3]);
            r.ciLow = Double.parseDouble(parts[4]);
            r.ciHigh = Double.parseDouble(parts[5]);
            r.cvPercent = Double.parseDouble(parts[6]);
            r.bandwidthBits = Double.parseDouble(parts[7]);
            return r;
        }
    }

    /** 协议结果（对应 Protocol CSV） */
    public static class ProtocolRecord {
        public String protocolName;
        public int bitLength;
        public double party1TimeMs;
        public double party2TimeMs;
        public double totalCompTimeMs;
        public double systemLatencyMs;
        public double commP1toP2Bits;
        public double commP2toP1Bits;
        public double totalBandwidthBits;
        public double cvPercent;
        public double systemLatencyHighMs;

        public static ProtocolRecord fromCSV(String line) {
            String[] parts = line.split(",");
            ProtocolRecord r = new ProtocolRecord();
            r.protocolName = parts[0];
            r.bitLength = Integer.parseInt(parts[1]);
            r.party1TimeMs = Double.parseDouble(parts[2]);
            r.party2TimeMs = Double.parseDouble(parts[3]);
            r.totalCompTimeMs = Double.parseDouble(parts[4]);
            r.systemLatencyMs = Double.parseDouble(parts[5]);
            r.commP1toP2Bits = Double.parseDouble(parts[6]);
            r.commP2toP1Bits = Double.parseDouble(parts[7]);
            r.totalBandwidthBits = Double.parseDouble(parts[8]);
            r.cvPercent = Double.parseDouble(parts[9]);
            r.systemLatencyHighMs = Double.parseDouble(parts[10]);
            return r;
        }
    }

    // ==================== CSV读取 ====================

    public static List<AlgorithmRecord> readAlgorithmCSV(String filename) throws IOException {
        List<AlgorithmRecord> results = new ArrayList<>();
        List<String> lines = Files.readAllLines(Paths.get(filename));
        
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (!line.isEmpty()) {
                results.add(AlgorithmRecord.fromCSV(line));
            }
        }
        System.out.println("[Read] " + filename + ": " + results.size() + " records");
        return results;
    }

    public static List<ProtocolRecord> readProtocolCSV(String filename) throws IOException {
        List<ProtocolRecord> results = new ArrayList<>();
        
        // 检查文件是否存在
        File file = new File(filename);
        if (!file.exists()) {
            System.out.println("[Info] " + filename + " 不存在，跳过");
            return results;
        }
        
        List<String> lines = Files.readAllLines(Paths.get(filename));
        
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i).trim();
            if (!line.isEmpty()) {
                results.add(ProtocolRecord.fromCSV(line));
            }
        }
        System.out.println("[Read] " + filename + ": " + results.size() + " records");
        return results;
    }

    // ==================== 分析报告生成 ====================

    /**
     * 报告1：算法可扩展性分析（审稿人意见7）
     */
    public static void generateAlgorithmReport(
            List<AlgorithmRecord> mpv, List<AlgorithmRecord> shed, List<AlgorithmRecord> dtpkc,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("============================================================");
            pw.println(" 算法可扩展性分析报告（审稿人意见7）");
            pw.println("============================================================");
            pw.println("生成时间: " + new Date());
            pw.println();
            pw.println("【重要说明】DT-PKC原始方案仅提供核心密码学原语，无多方协议定义。");
            pw.println("本报告聚焦核心算法性能对比（加密/解密操作）。");
            pw.println();

            // 统一命名映射
            String[][] algoMapping = {
                {"AddEnc", "AddEnc", "AddEnc"},
                {"AddDecMkey", "AddDecMkey", "AddDecMkey"},  // 强私钥解密
                {"AddDecPMkey1", "AddDecPMkey1", "AddDecPMkey1"},  // 部分解密1
                {"AddDecPMkey2", "AddDecPMkey2", "AddDecPMkey2"},  // 部分解密2
                {"AddDecPkey", "AddDecPkey", "AddDecPkey"},  // 私钥解密（MPV/DT-PKC有，SHED无）
                {"MulEnc", "MulEnc", "MulEnc"},
                {"MulDec", "MulDec", "MulDec"}
            };

            for (String[] mapping : algoMapping) {
                String mpvName = mapping[0];
                String shedName = mapping[1];
                String dtpkcName = mapping[2];
                
                // 检查是否有数据
                boolean hasMpv = mpv.stream().anyMatch(r -> r.algorithmName.equals(mpvName));
                boolean hasShed = shed.stream().anyMatch(r -> r.algorithmName.equals(shedName));
                boolean hasDtpkc = dtpkc.stream().anyMatch(r -> r.algorithmName.equals(dtpkcName));
                
                if (!hasMpv && !hasShed && !hasDtpkc) continue;

                pw.println("------------------------------------------------------------");
                pw.println("算法: " + mpvName);
                pw.println("------------------------------------------------------------");
                pw.printf("%-8s %-8s %-12s %-12s %-12s %-12s %-10s%n",
                    "|N|", "方案", "时间(ms)", "每比特(ms)", "归一化(512)", "吞吐(op/s)", "CV(%)");
                pw.println("------------------------------------------------------------");

                Map<Integer, AlgorithmRecord> mpvMap = filterByAlgoExact(mpv, mpvName);
                Map<Integer, AlgorithmRecord> shedMap = filterByAlgoExact(shed, shedName);
                Map<Integer, AlgorithmRecord> dtpkcMap = filterByAlgoExact(dtpkc, dtpkcName);

                Set<Integer> allBits = new TreeSet<>();
                allBits.addAll(mpvMap.keySet());
                allBits.addAll(shedMap.keySet());
                allBits.addAll(dtpkcMap.keySet());

                for (int bits : allBits) {
                    if (mpvMap.containsKey(bits)) {
                        printAlgoRecord(pw, bits, "MPV", mpvMap.get(bits));
                    }
                    if (shedMap.containsKey(bits)) {
                        printAlgoRecord(pw, bits, "SHED", shedMap.get(bits));
                    }
                    if (dtpkcMap.containsKey(bits)) {
                        printAlgoRecord(pw, bits, "DT-PKC", dtpkcMap.get(bits));
                    }
                }
                pw.println();
            }

            // 2048-bit加速比分析
            pw.println("============================================================");
            pw.println(" 2048-bit 性能对比总结");
            pw.println("============================================================");
            
            String[] keyAlgos = {"AddEnc", "AddDecMkey", "MulEnc", "MulDec"};
            for (String algo : keyAlgos) {
                Map<Integer, AlgorithmRecord> mpvMap = filterByAlgoExact(mpv, algo);
                Map<Integer, AlgorithmRecord> shedMap = filterByAlgoExact(shed, algo);
                Map<Integer, AlgorithmRecord> dtpkcMap = filterByAlgoExact(dtpkc, algo);
                
                AlgorithmRecord mpv2048 = mpvMap.get(2048);
                AlgorithmRecord shed2048 = shedMap.get(2048);
                AlgorithmRecord dtpkc2048 = dtpkcMap.get(2048);
                
                if (mpv2048 != null || shed2048 != null || dtpkc2048 != null) {
                    pw.println("\n算法: " + algo);
                    if (mpv2048 != null) pw.printf("  MPV:   %.3f ms%n", mpv2048.meanTimeMs);
                    if (shed2048 != null) pw.printf("  SHED:  %.3f ms%n", shed2048.meanTimeMs);
                    if (dtpkc2048 != null) pw.printf("  DT-PKC: %.3f ms%n", dtpkc2048.meanTimeMs);
                    
                    if (mpv2048 != null && shed2048 != null) {
                        double ratio = mpv2048.meanTimeMs / shed2048.meanTimeMs;
                        pw.printf("  → MPV/SHED: %.2fx (%s)%n", 
                            ratio, ratio < 1 ? "MPV更快" : "SHED更快");
                    }
                    if (mpv2048 != null && dtpkc2048 != null) {
                        double ratio = mpv2048.meanTimeMs / dtpkc2048.meanTimeMs;
                        pw.printf("  → MPV/DT-PKC: %.2fx (%s)%n",
                            ratio, ratio < 1 ? "MPV更快" : "DT-PKC更快");
                    }
                }
            }
        }
        System.out.println("[Report] 算法报告: " + filename);
    }

    private static void printAlgoRecord(PrintWriter pw, int bits, String scheme, AlgorithmRecord r) {
        pw.printf("%-8d %-8s %-12.4f %-12.6f %-12.4f %-12.2f %-10.2f%n",
            bits, scheme, r.meanTimeMs,
            r.meanTimeMs / bits,
            r.meanTimeMs / Math.pow(bits / 512.0, 2),
            1000.0 / r.meanTimeMs,
            r.cvPercent);
    }

    /**
     * 报告2：协议系统延迟分析（审稿人意见3核心 - System Latency）
     * 仅分析MPV和SHED，DT-PKC无原始协议
     */
    public static void generateProtocolLatencyReport(
            List<ProtocolRecord> mpv, List<ProtocolRecord> shed,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("============================================================");
            pw.println(" 协议系统延迟分析报告（审稿人意见3 - 核心）");
            pw.println("============================================================");
            pw.println("生成时间: " + new Date());
            pw.println();
            pw.println("【重要说明】");
            pw.println("• DT-PKC原始方案仅定义核心密码学原语，未设计多方交互协议");
            pw.println("• 本报告的System Latency分析仅针对MPV和SHED的协议级操作");
            pw.println("• DT-PKC的核心算法计算时间见 Report1_Algorithm_Scalability.txt");
            pw.println();
            pw.println("网络参数: RTT=20ms, 带宽=100Mbps(标准) / 1Gbps(企业)");
            pw.println("【系统延迟 = 计算时间 + 网络传输时间】");
            pw.println();

            // 获取所有协议（仅MPV和SHED）
            Set<String> allProtocols = new TreeSet<>();
            mpv.forEach(r -> allProtocols.add(r.protocolName));
            shed.forEach(r -> allProtocols.add(r.protocolName));

            // 分类协议
            Map<String, List<String>> categories = new LinkedHashMap<>();
            categories.put("混合密文转换操作", Arrays.asList(
                "MPV_AddtoMix", "MPV_MultoMix", 
                "SHED_AddToMix", "SHED_MulToMix",
                "MPV_MixtoAdd(AddtoMix)", "MPV_MixtoAdd(MultoMix)",
                "SHED_MixtoAdd(AddtoMix)", "SHED_MixtoAdd(MultoMix)",
                "MPV_MixtoMul(AddtoMix)", "MPV_MixtoMul(MultoMix)",
                "SHED_MixtoMul(AddtoMix)", "SHED_MixtoMul(MultoMix)"
            ));
            categories.put("MPV安全协议", Arrays.asList(
                "MPV_UR-ICDP", "MPV_ICVP", "MPV_PKRP"
            ));
            categories.put("SHED特有操作", Arrays.asList(
                // SHED的其他协议
            ));

            for (Map.Entry<String, List<String>> entry : categories.entrySet()) {
                String category = entry.getKey();
                List<String> protoList = entry.getValue();
                
                boolean hasData = protoList.stream().anyMatch(allProtocols::contains);
                if (!hasData) continue;

                pw.println("============================================================");
                pw.println(" " + category);
                pw.println("============================================================");
                pw.println();

                for (String proto : protoList) {
                    if (!allProtocols.contains(proto)) continue;

                    pw.println("------------------------------------------------------------");
                    pw.println("协议/操作: " + proto);
                    pw.println("------------------------------------------------------------");
                    pw.printf("%-8s %-8s %-10s %-10s %-10s %-12s %-12s %-10s%n",
                        "|N|", "方案", "P1时间(ms)", "P2时间(ms)", "计算总计(ms)",
                        "SysLat_100M(ms)", "SysLat_1G(ms)", "CV(%)");
                    pw.println("------------------------------------------------------------");

                    Map<Integer, ProtocolRecord> mpvMap = filterByProtocolExact(mpv, proto);
                    Map<Integer, ProtocolRecord> shedMap = filterByProtocolExact(shed, proto);

                    Set<Integer> allBits = new TreeSet<>();
                    allBits.addAll(mpvMap.keySet());
                    allBits.addAll(shedMap.keySet());

                    for (int bits : allBits) {
                        if (mpvMap.containsKey(bits)) {
                            printProtocolRecord(pw, bits, "MPV", mpvMap.get(bits));
                        }
                        if (shedMap.containsKey(bits)) {
                            printProtocolRecord(pw, bits, "SHED", shedMap.get(bits));
                        }
                    }

                    // 2048-bit通信代价分析
                    ProtocolRecord mpv2048 = mpvMap.get(2048);
                    ProtocolRecord shed2048 = shedMap.get(2048);
                    
                    pw.println();
                    pw.println("通信代价分析 (|N|=2048):");
                    if (mpv2048 != null) {
                        pw.printf("  MPV:  P1→P2=%.0f bits, P2→P1=%.0f bits, 总计=%.0f bits%n",
                            mpv2048.commP1toP2Bits, mpv2048.commP2toP1Bits, mpv2048.totalBandwidthBits);
                    }
                    if (shed2048 != null) {
                        pw.printf("  SHED: P1→P2=%.0f bits, P2→P1=%.0f bits, 总计=%.0f bits%n",
                            shed2048.commP1toP2Bits, shed2048.commP2toP1Bits, shed2048.totalBandwidthBits);
                    }
                    pw.println();
                }
            }

            // 关键发现总结
            pw.println("============================================================");
            pw.println(" 关键发现总结");
            pw.println("============================================================");
            pw.println();
            pw.println("1. MPV混合操作特点：");
            pw.println("   - AddtoMix: 仅U_i单方运算，通信量最小");
            pw.println("   - MultoMix: U_i和U_j双方运算，需要一轮交互");
            pw.println("   - MixtoAdd/MixtoMul: 双方多轮交互，计算复杂度最高");
            pw.println();
            pw.println("2. SHED切换操作特点：");
            pw.println("   - AddToMix/MulToMix: 单方或双方转换操作");
            pw.println("   - MixtoAdd/MixtoMul: 需KGC参与或双方协作");
            pw.println();
            pw.println("3. System Latency对比：");
            pw.println("   - 企业网络(1Gbps)下，通信延迟显著降低");
            pw.println("   - 计算密集型操作受网络带宽影响较小");
        }
        System.out.println("[Report] 协议延迟报告: " + filename);
    }

    private static void printProtocolRecord(PrintWriter pw, int bits, String scheme, ProtocolRecord r) {
        pw.printf("%-8d %-8s %-10.4f %-10.4f %-10.4f %-12.4f %-12.4f %-10.2f%n",
            bits, scheme, r.party1TimeMs, r.party2TimeMs,
            r.totalCompTimeMs, r.systemLatencyMs,
            r.systemLatencyHighMs, r.cvPercent);
    }

    /**
     * 报告3：MPV混合操作专项分析
     */
    public static void generateMPVMixReport(
            List<ProtocolRecord> mpvProtocols, String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("============================================================");
            pw.println(" MPV混合操作专项分析");
            pw.println("============================================================");
            pw.println("生成时间: " + new Date());
            pw.println();

            // 分类展示
            String[][] categories = {
                {"基础转换", "MPV_AddtoMix", "MPV_MultoMix"},
                {"MixtoAdd转换", "MPV_MixtoAdd(AddtoMix)", "MPV_MixtoAdd(MultoMix)"},
                {"MixtoMul转换", "MPV_MixtoMul(AddtoMix)", "MPV_MixtoMul(MultoMix)"},
                {"安全协议", "MPV_UR-ICDP", "MPV_ICVP", "MPV_PKRP"}
            };

            for (String[] category : categories) {
                String catName = category[0];
                pw.println("------------------------------------------------------------");
                pw.println(catName);
                pw.println("------------------------------------------------------------");
                pw.printf("%-25s %-8s %-12s %-12s %-12s %-15s %-12s%n",
                    "操作/协议", "|N|", "P1时间(ms)", "P2时间(ms)", "计算总计(ms)",
                    "通信量(bits)", "系统延迟(ms)");
                pw.println("------------------------------------------------------------");

                for (int i = 1; i < category.length; i++) {
                    String protoName = category[i];
                    List<ProtocolRecord> records = mpvProtocols.stream()
                        .filter(r -> r.protocolName.equals(protoName))
                        .sorted(Comparator.comparingInt(r -> r.bitLength))
                        .collect(Collectors.toList());

                    for (ProtocolRecord r : records) {
                        String p1Name = getParty1Name(protoName);
                        String p2Name = getParty2Name(protoName);
                        
                        pw.printf("%-25s %-8d %-12.4f %-12.4f %-12.4f %-15.0f %-12.4f%n",
                            protoName + "(" + p1Name + "-" + p2Name + ")",
                            r.bitLength, r.party1TimeMs, r.party2TimeMs,
                            r.totalCompTimeMs, r.totalBandwidthBits, r.systemLatencyMs);
                    }
                }
                pw.println();
            }

            // 详细说明
            pw.println("============================================================");
            pw.println(" 操作说明");
            pw.println("============================================================");
            pw.println();
            pw.println("AddtoMix (U_i单方):");
            pw.println("  - U_i使用联合公钥加密并转换，U_j仅接收");
            pw.println("  - 特点：计算简单，通信量最小");
            pw.println();
            pw.println("MultoMix (U_i→U_j双方):");
            pw.println("  - U_i加密平方后的明文，U_j转换为混合密文");
            pw.println("  - 特点：需要一轮交互，双方均有计算");
            pw.println();
            pw.println("MixtoAdd (U_i↔U_j多方):");
            pw.println("  - 双方协作去除乘法盲化，恢复加法密文");
            pw.println("  - 特点：多轮交互，计算最复杂，支持两种来源");
            pw.println();
            pw.println("MixtoMul (U_i↔U_j/KGC):");
            pw.println("  - 混合密文转换为乘法密文，需KGC或双方协作");
            pw.println("  - 特点：适合密钥托管场景，支持两种来源");
            pw.println();
            pw.println("UR-ICDP/ICVP/PKRP (完整协议):");
            pw.println("  - 用户注册、身份认证、私钥恢复");
            pw.println("  - 特点：多轮交互，包含验证和凭证操作");
        }
        System.out.println("[Report] MPV混合操作报告: " + filename);
    }

    private static String getParty1Name(String proto) {
        if (proto.contains("MixtoMul")) return "U_i";
        if (proto.contains("AddtoMix")) return "U_i";
        return "UI";
    }

    private static String getParty2Name(String proto) {
        if (proto.contains("MixtoMul")) return "KGC";
        if (proto.contains("ICVP")) return "UJ";
        if (proto.contains("PKRP")) return "KGC";
        return "UJ/KGC";
    }

    /**
     * 报告4：论文Table 4格式（核心操作对比 - 2048-bit）
     */
    public static void generateTable4(
            List<AlgorithmRecord> mpv, List<AlgorithmRecord> shed, List<AlgorithmRecord> dtpkc,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("=== Table 4: 核心密码学操作性能对比 (2048-bit) ===");
            pw.println();
            pw.println("【说明】本表对比三方方案的核心算法性能");
            pw.println("DT-PKC: 仅核心原语（无协议级操作）");
            pw.println("SHED: 核心原语 + 切换操作");
            pw.println("MPV: 核心原语 + 完整混合操作协议");
            pw.println();

            // 表头
            pw.printf("%-15s %-22s %-22s %-22s%n", "操作", "MPV", "SHED", "DT-PKC");
            pw.println("-".repeat(81));

            // 加法操作
            String[] addOps = {"AddEnc", "AddDecMkey", "AddDecPMkey1", "AddDecPMkey2", "AddDecPkey"};
            for (String op : addOps) {
                printTable4Row(pw, op, mpv, shed, dtpkc);
            }
            
            pw.println("-".repeat(81));
            
            // 乘法操作
            String[] mulOps = {"MulEnc", "MulDec"};
            for (String op : mulOps) {
                printTable4Row(pw, op, mpv, shed, dtpkc);
            }

            pw.println();
            pw.println("格式: 平均时间(ms) ± 95%CI半宽 (CV%)");
            pw.println("注: 所有测试基于1000次运行，剔除前10%和后10%异常值");
            pw.println("    时间格式: mean±(ciHigh-ciLow)/2 (cvPercent%)");
        }
        System.out.println("[Report] Table 4: " + filename);
    }

    private static void printTable4Row(PrintWriter pw, String op,
            List<AlgorithmRecord> mpv, List<AlgorithmRecord> shed, List<AlgorithmRecord> dtpkc) {
        
        StringBuilder line = new StringBuilder();
        line.append(String.format("%-15s ", op));

        AlgorithmRecord mpvR = findExact(mpv, op, 2048);
        AlgorithmRecord shedR = findExact(shed, op, 2048);
        AlgorithmRecord dtpkcR = findExact(dtpkc, op, 2048);

        line.append(formatAlgoForTable(mpvR));
        line.append(formatAlgoForTable(shedR));
        line.append(formatAlgoForTable(dtpkcR));

        pw.println(line);
    }

    private static String formatAlgoForTable(AlgorithmRecord r) {
        if (r == null) return String.format("%-22s ", "N/A");
        double ciHalf = (r.ciHigh - r.ciLow) / 2;
        return String.format("%6.3f±%5.3f(%4.1f%%) ", 
            r.meanTimeMs, ciHalf, r.cvPercent);
    }

    /**
     * 报告5：论文Table 6格式（协议系统延迟对比 - 仅MPV和SHED）
     */
    public static void generateTable6(
            List<ProtocolRecord> mpv, List<ProtocolRecord> shed,
            String filename) throws IOException {
        
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("=== Table 6: 协议系统延迟对比 (2048-bit) ===");
            pw.println();
            pw.println("【重要说明】");
            pw.println("• DT-PKC原始方案未定义多方交互协议，故不参与本表对比");
            pw.println("• 本表仅对比MPV和SHED的协议级System Latency");
            pw.println("• DT-PKC核心算法性能见Table 4");
            pw.println();
            pw.println("网络环境: 100Mbps标准带宽 / 1Gbps企业带宽");
            pw.println("系统延迟 = 计算时间 + 网络传输时间(RTT 20ms + 数据传输)");
            pw.println();

            // 获取所有协议
            Set<String> allProtocols = new TreeSet<>();
            mpv.forEach(r -> allProtocols.add(r.protocolName));
            shed.forEach(r -> allProtocols.add(r.protocolName));

            // 分类输出
            String[][] categories = {
                {"混合密文生成", "MPV_AddtoMix", "MPV_MultoMix", "SHED_AddToMix", "SHED_MulToMix"},
                {"MixtoAdd转换", "MPV_MixtoAdd(AddtoMix)", "MPV_MixtoAdd(MultoMix)", 
                 "SHED_MixtoAdd(AddtoMix)", "SHED_MixtoAdd(MultoMix)"},
                {"MixtoMul转换", "MPV_MixtoMul(AddtoMix)", "MPV_MixtoMul(MultoMix)",
                 "SHED_MixtoMul(AddtoMix)", "SHED_MixtoMul(MultoMix)"},
                {"MPV安全协议", "MPV_UR-ICDP", "MPV_ICVP", "MPV_PKRP"}
            };

            for (String[] category : categories) {
                String catName = category[0];
                boolean hasData = false;
                for (int i = 1; i < category.length; i++) {
                    if (allProtocols.contains(category[i])) {
                        hasData = true;
                        break;
                    }
                }
                if (!hasData) continue;

                pw.println("------------------------------------------------------------");
                pw.println(catName);
                pw.println("------------------------------------------------------------");
                pw.printf("%-25s %-28s %-28s %-12s%n",
                    "协议/操作", "MPV (SysLat/Comp/Comm)", 
                    "SHED (SysLat/Comp/Comm)", "MPV优势");
                pw.println("------------------------------------------------------------");

                // 收集该类别所有协议
                Set<String> catProtocols = new LinkedHashSet<>();
                for (int i = 1; i < category.length; i++) {
                    catProtocols.add(category[i]);
                }

                for (String proto : catProtocols) {
                    if (!allProtocols.contains(proto)) continue;

                    ProtocolRecord mpvR = findProtocolExact(mpv, proto, 2048);
                    ProtocolRecord shedR = findProtocolExact(shed, proto, 2048);

                    String mpvStr = formatProtocolForTable6(mpvR);
                    String shedStr = formatProtocolForTable6(shedR);
                    
                    String advantage;
                    if (mpvR != null && shedR != null) {
                        double speedup = shedR.systemLatencyMs / mpvR.systemLatencyMs;
                        advantage = String.format("%.2fx", speedup);
                    } else if (mpvR != null) {
                        advantage = "MPV独有";
                    } else if (shedR != null) {
                        advantage = "SHED独有";
                    } else {
                        advantage = "N/A";
                    }

                    pw.printf("%-25s %-28s %-28s %-12s%n",
                        proto, mpvStr, shedStr, advantage);
                }
                pw.println();
            }

            pw.println("============================================================");
            pw.println(" 格式说明");
            pw.println("============================================================");
            pw.println("SysLat/Comp/Comm = 系统延迟(计算时间/通信时间)");
            pw.println("  - 系统延迟: 端到端总延迟（含计算+网络）");
            pw.println("  - 计算时间: 各方纯计算时间之和");
            pw.println("  - 通信时间: RTT(20ms) + 数据传输时间");
            pw.println();
            pw.println("MPV优势: 系统延迟比值（SHED延迟/MPV延迟）");
            pw.println("  >1表示MPV更快，<1表示SHED更快");
            pw.println();
            pw.println("注: 基于1000次试验，剔除前10%和后10%异常值");
        }
        System.out.println("[Report] Table 6: " + filename);
    }

    private static String formatProtocolForTable6(ProtocolRecord r) {
        if (r == null) return "N/A";
        double commTime = r.systemLatencyMs - r.totalCompTimeMs;
        return String.format("%6.2f(%5.2f/%5.2f)",
            r.systemLatencyMs, r.totalCompTimeMs, commTime);
    }

    // ==================== 辅助方法 ====================

    private static Map<Integer, AlgorithmRecord> filterByAlgoExact(
            List<AlgorithmRecord> list, String algo) {
        Map<Integer, AlgorithmRecord> map = new HashMap<>();
        for (AlgorithmRecord r : list) {
            if (r.algorithmName.equals(algo)) {
                map.put(r.bitLength, r);
            }
        }
        return map;
    }

    private static Map<Integer, ProtocolRecord> filterByProtocolExact(
            List<ProtocolRecord> list, String proto) {
        Map<Integer, ProtocolRecord> map = new HashMap<>();
        for (ProtocolRecord r : list) {
            if (r.protocolName.equals(proto)) {
                map.put(r.bitLength, r);
            }
        }
        return map;
    }

    private static AlgorithmRecord findExact(List<AlgorithmRecord> list, String algo, int bits) {
        for (AlgorithmRecord r : list) {
            if (r.algorithmName.equals(algo) && r.bitLength == bits) {
                return r;
            }
        }
        return null;
    }

    private static ProtocolRecord findProtocolExact(List<ProtocolRecord> list, String proto, int bits) {
        for (ProtocolRecord r : list) {
            if (r.protocolName.equals(proto) && r.bitLength == bits) {
                return r;
            }
        }
        return null;
    }

    // ==================== 主入口 ====================

    public static void main(String[] args) {
        System.out.println("============================================================");
        System.out.println(" CSV结果分析工具 v3.0（DT-PKC协议已移除）");
        System.out.println("============================================================");
        System.out.println();
        System.out.println("更新说明:");
        System.out.println("• DT-PKC删除 benchmarkDistributedDecryption");
        System.out.println("• DT-PKC删除 benchmarkMultiKeySwitch");
        System.out.println("• System Latency分析仅针对MPV和SHED协议");
        System.out.println("• DT-PKC仅作为核心算法参照");
        System.out.println("• CSV文件路径更新为从子文件夹读取");
        System.out.println();

        // 检查必需文件（更新为子文件夹路径）
        String[][] requiredFiles = {
            {MPV_DATA_DIR + "MPV_All_Algorithms.csv", "MPV算法"},
            {MPV_DATA_DIR + "MPV_All_Protocols.csv", "MPV协议"},
            {SHED_DATA_DIR + "SHED_All_Algorithms.csv", "SHED算法"}, 
            {SHED_DATA_DIR + "SHED_All_Protocols.csv", "SHED协议"},
            {DTPKC_DATA_DIR + "DT-PKC_All_Algorithms.csv", "DT-PKC算法"}
            // 注意：DT-PKC_All_Protocols.csv 变为可选
        };

        System.out.println("检查CSV文件:");
        boolean allExist = true;
        for (String[] f : requiredFiles) {
            File file = new File(f[0]);
            boolean exists = file.exists();
            System.out.println("  " + (exists ? "✓" : "✗") + " " + f[0] + " (" + f[1] + ")");
            if (!exists) allExist = false;
        }

        // DT-PKC协议文件可选
        File dtpkcProtoFile = new File(DTPKC_DATA_DIR + "DT-PKC_All_Protocols.csv");
        boolean hasDtpkcProto = dtpkcProtoFile.exists();
        if (hasDtpkcProto) {
            System.out.println("  ! " + DTPKC_DATA_DIR + "DT-PKC_All_Protocols.csv 存在（将忽略，因DT-PKC无原始协议）");
        }

        if (!allExist) {
            System.out.println();
            System.out.println("【错误】必需CSV文件缺失！");
            System.out.println("请先运行以下命令生成CSV:");
            System.out.println("  java Code.review_mychage");
            System.out.println("  java Code.review_SHED");
            System.out.println("  java Code.review_DTPKC");
            return;
        }

        System.out.println();
        System.out.println("所有必需文件存在，开始分析...");
        System.out.println();

        try {
            // 读取所有CSV（更新为子文件夹路径）
            System.out.println("【步骤1】读取CSV文件...");
            List<AlgorithmRecord> mpvAlgo = readAlgorithmCSV(MPV_DATA_DIR + "MPV_All_Algorithms.csv");
            List<ProtocolRecord> mpvProto = readProtocolCSV(MPV_DATA_DIR + "MPV_All_Protocols.csv");
            
            List<AlgorithmRecord> shedAlgo = readAlgorithmCSV(SHED_DATA_DIR + "SHED_All_Algorithms.csv");
            List<ProtocolRecord> shedProto = readProtocolCSV(SHED_DATA_DIR + "SHED_All_Protocols.csv");
            
            List<AlgorithmRecord> dtpkcAlgo = readAlgorithmCSV(DTPKC_DATA_DIR + "DT-PKC_All_Algorithms.csv");
            // DT-PKC协议文件可选读取
            List<ProtocolRecord> dtpkcProto = readProtocolCSV(DTPKC_DATA_DIR + "DT-PKC_All_Protocols.csv");
            
            if (!dtpkcProto.isEmpty()) {
                System.out.println("[Warning] DT-PKC存在协议数据，但将忽略（非原始协议）");
                dtpkcProto.clear(); // 清空，确保不参与分析
            }

            // 生成报告
            System.out.println();
            System.out.println("【步骤2】生成分析报告...");
            
            generateAlgorithmReport(mpvAlgo, shedAlgo, dtpkcAlgo,
                "Report1_Algorithm_Scalability.txt");
            
            generateProtocolLatencyReport(mpvProto, shedProto,
                "Report2_Protocol_Latency【审稿人核心】.txt");
            
            generateMPVMixReport(mpvProto,
                "Report3_MPV_Mix_Operations.txt");
            
            generateTable4(mpvAlgo, shedAlgo, dtpkcAlgo,
                "Report4_Table4_Core_Operations.txt");
            
            generateTable6(mpvProto, shedProto,
                "Report5_Table6_Protocol_Latency.txt");

            System.out.println();
            System.out.println("============================================================");
            System.out.println(" 分析完成！");
            System.out.println("============================================================");
            System.out.println("生成文件:");
            System.out.println("  1. Report1_Algorithm_Scalability.txt");
            System.out.println("     - 三方核心算法性能对比");
            System.out.println("     - 包含DT-PKC作为算法参照");
            System.out.println();
            System.out.println("  2. Report2_Protocol_Latency【审稿人核心】.txt");
            System.out.println("     - 仅MPV和SHED的System Latency分析");
            System.out.println("     - 明确标注DT-PKC无原始协议");
            System.out.println();
            System.out.println("  3. Report3_MPV_Mix_Operations.txt");
            System.out.println("     - MPV混合操作详细分析");
            System.out.println();
            System.out.println("  4. Report4_Table4_Core_Operations.txt");
            System.out.println("     - 论文Table 4格式（2048-bit算法对比）");
            System.out.println();
            System.out.println("  5. Report5_Table6_Protocol_Latency.txt");
            System.out.println("     - 论文Table 6格式（仅MPV vs SHED协议对比）");
            System.out.println("     - 标注DT-PKC不参与协议对比");
            System.out.println("============================================================");

        } catch (Exception e) {
            System.err.println("分析失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
