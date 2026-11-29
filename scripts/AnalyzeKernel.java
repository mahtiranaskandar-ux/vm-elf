import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class ImportKallsyms extends GhidraScript {

    // أنواع تمثّل دوال قابلة للتنفيذ (code) في صيغة kallsyms
    private static final String CODE_TYPES = "tTwW";

    @Override
    public void run() throws Exception {

        String[] args = getScriptArgs();

        if (args.length < 1) {
            throw new IllegalArgumentException(
                "Usage: ImportKallsyms.java <kallsyms_full.txt path>");
        }

        File kallsymsFile = new File(args[0]);

        if (!kallsymsFile.exists()) {
            throw new IllegalArgumentException(
                "kallsyms file not found: " + kallsymsFile);
        }

        AddressSpace space =
            currentProgram.getAddressFactory().getDefaultAddressSpace();

        SymbolTable symbolTable = currentProgram.getSymbolTable();

        int created = 0;
        int labeled = 0;
        int skipped = 0;
        int lineNum = 0;

        println("[KALLSYMS] Reading: " + kallsymsFile.getAbsolutePath());

        try (BufferedReader reader =
                 new BufferedReader(new FileReader(kallsymsFile))) {

            String line;

            while ((line = reader.readLine()) != null) {

                lineNum++;

                if (monitor.isCancelled()) {
                    break;
                }

                line = line.trim();
                if (line.isEmpty()) {
                    continue;
                }

                // تنسيق: <hex_addr> <type_char> <name> [اسم وحدة اختياري]
                String[] parts = line.split("\\s+", 3);

                if (parts.length < 3) {
                    skipped++;
                    continue;
                }

                String addrHex = parts[0];
                String typeChar = parts[1];
                String name = parts[2];

                // تجاهل الأسماء المركّبة غير المفيدة (CFI jump tables، إلخ)
                // أبقها معطّلة إن أردت استيرادها لاحقًا أيضًا
                // if (name.endsWith(".cfi_jt")) { skipped++; continue; }

                try {
                    BigInteger addrValue = new BigInteger(addrHex, 16);
                    Address address = space.getAddress(addrValue.longValue());

                    boolean isCode = typeChar.length() == 1
                        && CODE_TYPES.indexOf(typeChar.charAt(0)) >= 0;

                    if (isCode) {
                        Function existing =
                            getFunctionAt(address);

                        if (existing == null) {
                            Function fn = createFunction(address, name);

                            if (fn != null) {
                                created++;
                            } else {
                                // فشل إنشاء دالة (قد تكون داخل دالة أخرى)
                                // → أضفه كـ label على الأقل
                                symbolTable.createLabel(
                                    address, name,
                                    SourceType.IMPORTED);
                                labeled++;
                            }
                        } else {
                            // الدالة موجودة مسبقًا (غالبًا باسم FUN_xxxx)
                            // أعد تسميتها بالاسم الحقيقي من kallsyms
                            if (!existing.getName().equals(name)) {
                                existing.setName(
                                    name, SourceType.IMPORTED);
                            }
                            labeled++;
                        }
                    } else {
                        // رمز بيانات (data/变量) — label فقط
                        symbolTable.createLabel(
                            address, name, SourceType.IMPORTED);
                        labeled++;
                    }

                } catch (Exception e) {
                    skipped++;
                    if (skipped <= 20) {
                        println("[WARN] line " + lineNum
                            + " (" + line + "): "
                            + e.getClass().getSimpleName()
                            + " " + e.getMessage());
                    }
                }

                if ((created + labeled) % 5000 == 0
                        && (created + labeled) > 0) {
                    println("[KALLSYMS] progress: "
                        + created + " functions created, "
                        + labeled + " labeled, "
                        + skipped + " skipped");
                }
            }
        }

        println("[KALLSYMS] DONE. functions_created=" + created
            + " labeled=" + labeled
            + " skipped=" + skipped
            + " total_lines=" + lineNum);
    }
}
