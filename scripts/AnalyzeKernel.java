import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

public class AnalyzeKernel extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length == 0) {
            println("Error: No search query provided.");
            return;
        }

        String query = args.trim();
        FunctionManager fm = currentProgram.getFunctionManager();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        long imageBase = currentProgram.getImageBase().getOffset();
        String outDir = "/tmp/ghidra_out/";
        new File(outDir).mkdirs();

        // 1. البحث عن الدوال بالاسم الجزئي أو الكامل أو العنوان
        List<Function> matchedFuncs = new ArrayList<>();
        if (query.toLowerCase().startsWith("0x")) {
            try {
                Address addr = toAddr(query);
                Function f = fm.getFunctionAt(addr);
                if (f == null) {
                    f = createFunction(addr, "sub_" + query);
                }
                if (f != null) {
                    matchedFuncs.add(f);
                }
            } catch (Exception ignored) {}
        }

        if (matchedFuncs.isEmpty()) {
            String qLower = query.toLowerCase();
            for (Function f : fm.getFunctions(true)) {
                if (f.getName().toLowerCase().contains(qLower)) {
                    matchedFuncs.add(f);
                }
            }
        }

        matchedFuncs.sort(Comparator
            .comparing((Function f) -> !f.getName().equalsIgnoreCase(query))
            .thenComparingInt(f -> f.getName().length()));

        // 2. البحث عن التراكيب (Structs) مثل struct cred لاستخراج الحجم والإزاحات
        List<Structure> matchedStructs = new ArrayList<>();
        Iterator<DataType> dtIter = dtm.getAllDataTypes();
        while (dtIter.hasNext()) {
            DataType dt = dtIter.next();
            if (dt instanceof Structure && dt.getName().toLowerCase().contains(query.toLowerCase())) {
                matchedStructs.add((Structure) dt);
            }
        }

        // 3. كتابة التقرير الشامل
        try (PrintWriter rf = new PrintWriter(new FileWriter(outDir + "report.txt"))) {
            rf.println("Search Query : " + query);
            rf.println("Image Base   : 0x" + Long.toHexString(imageBase));
            rf.println("Matched Funcs: " + matchedFuncs.size());
            rf.println();

            rf.println("=========================================");
            rf.println("STRUCTS & SIZES (e.g. cred_size)");
            rf.println("=========================================");
            if (matchedStructs.isEmpty()) {
                rf.println("No DWARF struct definitions found in binary (check *_asm.txt & *_decompiled.c).");
            } else {
                for (Structure s : matchedStructs) {
                    rf.printf("Struct: %s | Total Size: %d bytes (0x%x)%n",
                        s.getName(), s.getLength(), s.getLength());
                    for (DataTypeComponent comp : s.getComponents()) {
                        String fname = comp.getFieldName() != null ? comp.getFieldName() : "unnamed";
                        rf.printf("  +0x%x (%d bytes) : %s (%s)%n",
                            comp.getOffset(), comp.getLength(), fname, comp.getDataType().getName());
                    }
                    rf.println();
                }
            }
            rf.println();

            rf.println("=========================================");
            rf.println("ALL MATCHED FUNCTIONS & BASE OFFSETS");
            rf.println("=========================================");
            for (Function f : matchedFuncs) {
                long offset = f.getEntryPoint().getOffset() - imageBase;
                rf.printf("- %s | Addr: %s | Base Offset: 0x%x | Size: %d bytes%n",
                    f.getName(), f.getEntryPoint(), offset, f.getBody().getNumAddresses());
            }
            rf.println();

            rf.println("=========================================");
            rf.println("XREFS (CALLERS & CALLEES) FOR TOP 15 MATCHES");
            rf.println("=========================================");
            int limit = Math.min(15, matchedFuncs.size());
            for (int i = 0; i < limit; i++) {
                Function f = matchedFuncs.get(i);
                Address entry = f.getEntryPoint();
                rf.printf("%n>>> Function: %s (Base Offset: 0x%x)%n",
                    f.getName(), entry.getOffset() - imageBase);

                rf.println("  [Callers]:");
                for (Reference ref : getReferencesTo(entry)) {
                    if (ref.getReferenceType().isCall()) {
                        Address fromAddr = ref.getFromAddress();
                        Function caller = fm.getFunctionContaining(fromAddr);
                        if (caller != null) {
                            long callerBaseOff = caller.getEntryPoint().getOffset() - imageBase;
                            long callSiteOff = fromAddr.getOffset() - caller.getEntryPoint().getOffset();
                            rf.printf("    <- %s (Base Offset: 0x%x) at %s (+0x%x inside caller)%n",
                                caller.getName(), callerBaseOff, fromAddr, callSiteOff);
                        }
                    }
                }

                rf.println("  [Callees]:");
                Set<Function> callees = f.getCalledFunctions(monitor);
                for (Function callee : callees) {
                    long calleeBaseOff = callee.getEntryPoint().getOffset() - imageBase;
                    rf.printf("    -> %s (Base Offset: 0x%x)%n", callee.getName(), calleeBaseOff);
                }
            }
        }

        // 4. فك الترجمة إلى C واستخراج Assembly للدوال المهمة وأول نتيجة
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        for (int i = 0; i < matchedFuncs.size(); i++) {
            Function f = matchedFuncs.get(i);
            String name = f.getName();
            if (i == 0 || name.equals("prepare_creds") || name.equals("commit_creds")
                || name.equals("put_cred_rcu") || name.equals("override_creds")
                || name.equals("cred_alloc_blank")) {

                String safeName = name.replace("/", "_");
                DecompileResults res = ifc.decompileFunction(f, 120, monitor);
                if (res != null && res.decompileCompleted()) {
                    try (PrintWriter cf = new PrintWriter(new FileWriter(outDir + safeName + "_decompiled.c"))) {
                        cf.println(res.getDecompiledFunction().getC());
                    }
                }

                try (PrintWriter af = new PrintWriter(new FileWriter(outDir + safeName + "_asm.txt"))) {
                    long entryOff = f.getEntryPoint().getOffset();
                    InstructionIterator instIter = currentProgram.getListing().getInstructions(f.getBody(), true);
                    while (instIter.hasNext()) {
                        Instruction inst = instIter.next();
                        long relOff = inst.getAddress().getOffset() - entryOff;
                        af.printf("+0x%04x | %s : %s%n", relOff, inst.getAddress(), inst.toString());
                    }
                }
            }
        }

        println("Done! Reports saved to " + outDir);
    }
}
