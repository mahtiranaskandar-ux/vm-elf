
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashSet;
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
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class AnalyzeKernel extends GhidraScript {

    private static final String OUT_DIR = "/tmp/ghidra_out/";

    // Maximum number of functions collected through call-graph expansion.
    private static final int MAX_ANALYSIS_FUNCTIONS = 500;

    // Expand callers and callees this many levels from matching functions.
    private static final int CALL_GRAPH_DEPTH = 2;

    // Maximum references printed for any one matching symbol.
    private static final int MAX_REFS_PER_SYMBOL = 200;

    @Override
    public void run() throws Exception {

        String[] args = getScriptArgs();

        if (args == null || args.length == 0) {
            println("Usage: AnalyzeKernel.java <query>");
            println("Examples: cred | commit_creds | init_cred");
            println("Address example: 0xffffffc008185f4c");
            return;
        }

        String query = String.join(" ", args).trim();

        if (query.isEmpty()) {
            printerr("Empty search query.");
            return;
        }

        File outDir = new File(OUT_DIR);

        if (!outDir.exists() && !outDir.mkdirs()) {
            printerr("Cannot create output directory: " + OUT_DIR);
            return;
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Memory memory = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();
        Address imageBaseAddress = currentProgram.getImageBase();
        long imageBase = imageBaseAddress.getOffset();

        println("======================================");
        println("KERNEL ANALYSIS");
        println("Query: " + query);
        println("Program: " + currentProgram.getName());
        println("Image Base: " + imageBaseAddress);
        println("Output: " + OUT_DIR);
        println("Call graph depth: " + CALL_GRAPH_DEPTH);
        println("Function cap: " + MAX_ANALYSIS_FUNCTIONS);
        println("======================================");

        writeMemoryReport(memory, imageBaseAddress, outDir);

        // 1. Find functions matching the query or address.
        List<Function> matchedFuncs = findFunctions(
            query, fm, memory
        );

        matchedFuncs.sort(
            Comparator.comparing(
                (Function f) -> !f.getName().equalsIgnoreCase(query)
            ).thenComparing(f -> f.getEntryPoint())
        );

        // 2. Find matching structures.
        List<Structure> matchedStructs = findStructures(dtm, query);

        // 3. Find matching symbols and references to their addresses.
        List<Symbol> matchedSymbols = findSymbols(query);

        // 4. Expand through callers and callees.
        List<Function> analysisFuncs = expandCallGraph(
            matchedFuncs, fm, CALL_GRAPH_DEPTH
        );

        println("Direct function matches: " + matchedFuncs.size());
        println("Matching structures: " + matchedStructs.size());
        println("Matching symbols: " + matchedSymbols.size());
        println("Functions in expanded graph: " + analysisFuncs.size());

        // 5. Write reports.
        writeMainReport(
            new File(outDir, "report.txt"),
            query,
            imageBaseAddress,
            imageBase,
            matchedFuncs,
            analysisFuncs,
            matchedStructs,
            matchedSymbols,
            fm
        );

        writeSymbolReferenceReport(
            new File(outDir, "symbol_references.txt"),
            matchedSymbols,
            fm,
            imageBase
        );

        writeCallGraphReport(
            new File(outDir, "call_graph.txt"),
            analysisFuncs,
            fm,
            imageBase
        );

        // 6. Decompile and export assembly.
        int exportedC = 0;
        int exportedAsm = 0;
        int failedC = 0;
        int failedAsm = 0;

        DecompInterface ifc = new DecompInterface();

        try {
            if (!ifc.openProgram(currentProgram)) {
                printerr("Decompiler could not open the program.");
                printerr(ifc.getLastMessage());
                return;
            }

            for (int i = 0; i < analysisFuncs.size(); i++) {
                monitor.checkCancelled();

                Function f = analysisFuncs.get(i);
                String name = f.getName();
                String safeName = name.replaceAll(
                    "[^a-zA-Z0-9._-]", "_"
                );

                String prefix = String.format(
                    "%04d_%s_%s",
                    i + 1,
                    safeName,
                    f.getEntryPoint().toString().replace(':', '_')
                );

                println(
                    "[" + (i + 1) + "/" + analysisFuncs.size() +
                    "] " + name + " @ " + f.getEntryPoint()
                );

                // Export decompiled C.
                File cFile = new File(
                    outDir, prefix + "_decompiled.c"
                );

                try (PrintWriter cf = new PrintWriter(
                        new FileWriter(cFile))) {

                    DecompileResults res =
                        ifc.decompileFunction(f, 120, monitor);

                    if (res != null &&
                        res.decompileCompleted() &&
                        res.getDecompiledFunction() != null) {

                        cf.println(
                            res.getDecompiledFunction().getC()
                        );
                        exportedC++;

                    } else {
                        String reason = res == null
                            ? "Decompiler returned null."
                            : res.getErrorMessage();

                        cf.println("DECOMPILATION FAILED");
                        cf.println("Function: " + name);
                        cf.println("Entry: " + f.getEntryPoint());
                        cf.println("Reason: " + reason);
                        failedC++;
                    }

                } catch (Exception e) {
                    failedC++;
                    println("C export failed: " + name +
                        " : " + e.getMessage());
                }

                // Export disassembly.
                File asmFile = new File(
                    outDir, prefix + "_asm.txt"
                );

                try (PrintWriter af = new PrintWriter(
                        new FileWriter(asmFile))) {

                    af.println("Function: " + name);
                    af.println("Entry: " + f.getEntryPoint());
                    af.println("Image Base: " + imageBaseAddress);
                    af.printf(
                        "Image Offset: 0x%x%n",
                        f.getEntryPoint().getOffset() - imageBase
                    );
                    af.println("Body: " + f.getBody());
                    af.println();

                    InstructionIterator iter =
                        listing.getInstructions(f.getBody(), true);

                    while (iter.hasNext()) {
                        monitor.checkCancelled();
                        Instruction inst = iter.next();

                        af.printf(
                            "%s | %s%n",
                            inst.getAddress(),
                            inst.toString()
                        );
                    }

                    exportedAsm++;

                } catch (Exception e) {
                    failedAsm++;
                    println("Assembly export failed: " + name +
                        " : " + e.getMessage());
                }
            }

        } finally {
            ifc.dispose();
        }

        // 7. Export statistics.
        File statsFile = new File(
            outDir, "export_summary.txt"
        );

        try (PrintWriter sf = new PrintWriter(
                new FileWriter(statsFile))) {

            sf.println("KERNEL ANALYSIS SUMMARY");
            sf.println("=======================");
            sf.println("Query: " + query);
            sf.println("Program: " + currentProgram.getName());
            sf.println("Image Base: " + imageBaseAddress);
            sf.println("Direct function matches: " + matchedFuncs.size());
            sf.println("Matching structures: " + matchedStructs.size());
            sf.println("Matching symbols: " + matchedSymbols.size());
            sf.println("Expanded functions: " + analysisFuncs.size());
            sf.println("Call graph depth: " + CALL_GRAPH_DEPTH);
            sf.println("Function cap: " + MAX_ANALYSIS_FUNCTIONS);
            sf.println("C exports successful: " + exportedC);
            sf.println("Assembly exports successful: " + exportedAsm);
            sf.println("C export failures: " + failedC);
            sf.println("Assembly export failures: " + failedAsm);
        }

        println("======================================");
        println("Analysis finished.");
        println("Direct matches: " + matchedFuncs.size());
        println("Expanded functions: " + analysisFuncs.size());
        println("C exports: " + exportedC);
        println("Assembly exports: " + exportedAsm);
        println("C failures: " + failedC);
        println("Assembly failures: " + failedAsm);
        println("Reports: " + OUT_DIR);
        println("======================================");
    }

    private List<Function> findFunctions(
        String query,
        FunctionManager fm,
        Memory memory
    ) throws Exception {

        List<Function> result = new ArrayList<>();

        if (isAddressQuery(query)) {
            Address addr = parseAddress(query);

            if (addr == null || !memory.contains(addr)) {
                println("Address is invalid or outside loaded memory.");
                return result;
            }

            Function f = fm.getFunctionAt(addr);

            if (f == null) {
                f = fm.getFunctionContaining(addr);
            }

            if (f == null) {
                println("No function defined at address: " + addr);
                println("Create/analyze the function in Ghidra first if needed.");
            } else {
                result.add(f);
            }

            return result;
        }

        String qLower = query.toLowerCase();

        for (Function f : fm.getFunctions(true)) {
            monitor.checkCancelled();

            if (f.getName().toLowerCase().contains(qLower)) {
                result.add(f);
            }
        }

        return result;
    }

    private List<Structure> findStructures(
        DataTypeManager dtm,
        String query
    ) throws Exception {

        List<Structure> result = new ArrayList<>();
        Iterator<DataType> iter = dtm.getAllDataTypes();
        String qLower = query.toLowerCase();

        while (iter.hasNext()) {
            monitor.checkCancelled();

            DataType dt = iter.next();

            if (dt instanceof Structure &&
                dt.getName().toLowerCase().contains(qLower)) {
                result.add((Structure) dt);
            }
        }

        result.sort(Comparator.comparing(Structure::getName));
        return result;
    }

    private List<Symbol> findSymbols(String query) throws Exception {

        List<Symbol> result = new ArrayList<>();
        SymbolIterator iter =
            currentProgram.getSymbolTable().getAllSymbols(true);

        String qLower = query.toLowerCase();

        while (iter.hasNext()) {
            monitor.checkCancelled();

            Symbol sym = iter.next();

            if (sym.getName().toLowerCase().contains(qLower)) {
                result.add(sym);
            }
        }

        result.sort(
            Comparator.comparing((Symbol s) -> s.getAddress())
                .thenComparing(Symbol::getName)
        );

        return result;
    }

    private List<Function> expandCallGraph(
        List<Function> seeds,
        FunctionManager fm,
        int maxDepth
    ) throws Exception {

        LinkedHashSet<Function> visited = new LinkedHashSet<>();
        List<Function> frontier = new ArrayList<>();

        for (Function f : seeds) {
            if (visited.add(f)) {
                frontier.add(f);
            }
        }

        for (int depth = 0; depth < maxDepth; depth++) {
            List<Function> next = new ArrayList<>();

            for (Function f : frontier) {
                monitor.checkCancelled();

                // Outgoing calls: functions called by this function.
                try {
                    Set<Function> callees =
                        f.getCalledFunctions(monitor);

                    for (Function callee : callees) {
                        if (visited.size() >= MAX_ANALYSIS_FUNCTIONS) {
                            break;
                        }

                        if (visited.add(callee)) {
                            next.add(callee);
                        }
                    }
                } catch (Exception e) {
                    println("Callee scan failed for " + f.getName() +
                        ": " + e.getMessage());
                }

                // Incoming calls: functions calling this function.
                for (Reference ref :
                        getReferencesTo(f.getEntryPoint())) {

                    monitor.checkCancelled();

                    if (!ref.getReferenceType().isCall()) {
                        continue;
                    }

                    Function caller = fm.getFunctionContaining(
                        ref.getFromAddress()
                    );

                    if (caller != null &&
                        visited.size() < MAX_ANALYSIS_FUNCTIONS &&
                        visited.add(caller)) {
                        next.add(caller);
                    }
                }

                if (visited.size() >= MAX_ANALYSIS_FUNCTIONS) {
                    break;
                }
            }

            frontier = next;

            if (frontier.isEmpty() ||
                visited.size() >= MAX_ANALYSIS_FUNCTIONS) {
                break;
            }
        }

        List<Function> result = new ArrayList<>(visited);
        result.sort(
            Comparator.comparing((Function f) -> f.getEntryPoint())
        );
        return result;
    }

    private void writeMainReport(
        File file,
        String query,
        Address imageBaseAddress,
        long imageBase,
        List<Function> matchedFuncs,
        List<Function> analysisFuncs,
        List<Structure> matchedStructs,
        List<Symbol> matchedSymbols,
        FunctionManager fm
    ) throws Exception {

        try (PrintWriter out = new PrintWriter(new FileWriter(file))) {

            out.println("KERNEL ANALYSIS REPORT");
            out.println("======================");
            out.println("Query: " + query);
            out.println("Program: " + currentProgram.getName());
            out.println("Image Base: " + imageBaseAddress);
            out.println("Direct function matches: " + matchedFuncs.size());
            out.println("Expanded functions: " + analysisFuncs.size());
            out.println("Matched structures: " + matchedStructs.size());
            out.println("Matched symbols: " + matchedSymbols.size());
            out.println();

            out.println("========================================");
            out.println("MATCHED STRUCTURES AND FIELD OFFSETS");
            out.println("========================================");

            if (matchedStructs.isEmpty()) {
                out.println("No matching structures found.");
                out.println(
                    "Type/debug information may be absent, or the type " +
                    "may not be loaded into Ghidra."
                );
            }

            for (Structure s : matchedStructs) {
                out.printf(
                    "%nStructure: %s | Size: %d bytes (0x%x)%n",
                    s.getName(), s.getLength(), s.getLength()
                );

                for (DataTypeComponent comp : s.getComponents()) {
                    String fieldName = comp.getFieldName() == null
                        ? "unnamed"
                        : comp.getFieldName();

                    out.printf(
                        "  +0x%x | Size: %d | Field: %s | Type: %s%n",
                        comp.getOffset(),
                        comp.getLength(),
                        fieldName,
                        comp.getDataType().getName()
                    );
                }
            }

            out.println();
            out.println("========================================");
            out.println("DIRECT FUNCTION MATCHES");
            out.println("========================================");

            for (Function f : matchedFuncs) {
                printFunctionLine(out, f, imageBase);
            }

            out.println();
            out.println("========================================");
            out.println("EXPANDED CALL-GRAPH FUNCTIONS");
            out.println("========================================");

            for (Function f : analysisFuncs) {
                printFunctionLine(out, f, imageBase);
            }

            out.println();
            out.println("========================================");
            out.println("MATCHED SYMBOLS");
            out.println("========================================");

            for (Symbol sym : matchedSymbols) {
                out.printf(
                    "%s | Address: %s | Offset: 0x%x | Type: %s%n",
                    sym.getName(),
                    sym.getAddress(),
                    sym.getAddress().getOffset() - imageBase,
                    sym.getSymbolType()
                );
            }

            out.println();
            out.println("========================================");
            out.println("CALLERS AND CALLEES");
            out.println("========================================");

            for (Function f : analysisFuncs) {
                monitor.checkCancelled();

                out.printf(
                    "%n>>> %s | Entry: %s | Offset: 0x%x%n",
                    f.getName(),
                    f.getEntryPoint(),
                    f.getEntryPoint().getOffset() - imageBase
                );

                out.println("  [Callers]");

                for (Reference ref :
                        getReferencesTo(f.getEntryPoint())) {

                    if (!ref.getReferenceType().isCall()) {
                        continue;
                    }

                    Function caller = fm.getFunctionContaining(
                        ref.getFromAddress()
                    );

                    if (caller != null) {
                        out.printf(
                            "    <- %s | Entry: %s | Call site: %s%n",
                            caller.getName(),
                            caller.getEntryPoint(),
                            ref.getFromAddress()
                        );
                    }
                }

                out.println("  [Callees]");

                try {
                    Set<Function> callees =
                        f.getCalledFunctions(monitor);

                    for (Function callee : callees) {
                        out.printf(
                            "    -> %s | Entry: %s | Offset: 0x%x%n",
                            callee.getName(),
                            callee.getEntryPoint(),
                            callee.getEntryPoint().getOffset() - imageBase
                        );
                    }
                } catch (Exception e) {
                    out.println("    Enumeration failed: " + e.getMessage());
                }
            }
        }
    }

    private void printFunctionLine(
        PrintWriter out,
        Function f,
        long imageBase
    ) {
        out.printf(
            "%s | Address: %s | Image Offset: 0x%x | Body Addresses: %d%n",
            f.getName(),
            f.getEntryPoint(),
            f.getEntryPoint().getOffset() - imageBase,
            f.getBody().getNumAddresses()
        );
    }

    private void writeSymbolReferenceReport(
        File file,
        List<Symbol> symbols,
        FunctionManager fm,
        long imageBase
    ) throws Exception {

        try (PrintWriter out = new PrintWriter(new FileWriter(file))) {

            out.println("SYMBOL REFERENCE REPORT");
            out.println("=======================");

            for (Symbol sym : symbols) {
                monitor.checkCancelled();

                Address target = sym.getAddress();

                out.printf(
                    "%nSymbol: %s | Address: %s | Offset: 0x%x | Type: %s%n",
                    sym.getName(),
                    target,
                    target.getOffset() - imageBase,
                    sym.getSymbolType()
                );

                Reference[] refs = getReferencesTo(target);

                if (refs.length == 0) {
                    out.println("  No references found by Ghidra.");
                    continue;
                }

                int count = 0;

                for (Reference ref : refs) {
                    monitor.checkCancelled();

                    if (count >= MAX_REFS_PER_SYMBOL) {
                        out.println("  Reference output truncated at " +
                            MAX_REFS_PER_SYMBOL);
                        break;
                    }

                    Address from = ref.getFromAddress();
                    Function owner = fm.getFunctionContaining(from);

                    out.printf(
                        "  <- From: %s | Type: %s",
                        from,
                        ref.getReferenceType()
                    );

                    if (owner != null) {
                        out.printf(
                            " | Function: %s @ %s",
                            owner.getName(),
                            owner.getEntryPoint()
                        );
                    }

                    out.println();
                    count++;
                }
            }
        }
    }

    private void writeCallGraphReport(
        File file,
        List<Function> funcs,
        FunctionManager fm,
        long imageBase
    ) throws Exception {

        try (PrintWriter out = new PrintWriter(new FileWriter(file))) {

            out.println("CALL GRAPH REPORT");
            out.println("=================");

            for (Function f : funcs) {
                monitor.checkCancelled();

                out.printf(
                    "%nFUNCTION %s | %s | Offset: 0x%x%n",
                    f.getName(),
                    f.getEntryPoint(),
                    f.getEntryPoint().getOffset() - imageBase
                );

                out.println("CALLS:");

                try {
                    for (Function callee :
                            f.getCalledFunctions(monitor)) {
                        out.printf(
                            "  -> %s | %s%n",
                            callee.getName(),
                            callee.getEntryPoint()
                        );
                    }
                } catch (Exception e) {
                    out.println("  Error: " + e.getMessage());
                }

                out.println("CALLED BY:");

                for (Reference ref :
                        getReferencesTo(f.getEntryPoint())) {

                    if (!ref.getReferenceType().isCall()) {
                        continue;
                    }

                    Function caller = fm.getFunctionContaining(
                        ref.getFromAddress()
                    );

                    if (caller != null) {
                        out.printf(
                            "  <- %s | %s | Site: %s%n",
                            caller.getName(),
                            caller.getEntryPoint(),
                            ref.getFromAddress()
                        );
                    }
                }
            }
        }
    }

    private boolean isAddressQuery(String query) {
        String q = query.trim();

        if (q.startsWith("0x") || q.startsWith("0X")) {
            q = q.substring(2);
        }

        return q.matches("[0-9a-fA-F]{8,16}");
    }

    private Address parseAddress(String query) {
        String q = query.trim();

        if (q.startsWith("0x") || q.startsWith("0X")) {
            q = q.substring(2);
        }

        return currentProgram.getAddressFactory()
            .getDefaultAddressSpace()
            .getAddress(q, 16);
    }

    private void writeMemoryReport(
        Memory memory,
        Address imageBaseAddress,
        File outDir
    ) throws Exception {

        File file = new File(outDir, "memory_map.txt");

        try (PrintWriter out = new PrintWriter(new FileWriter(file))) {

            out.println("PROGRAM MEMORY MAP");
            out.println("==================");
            out.println("Image Base: " + imageBaseAddress);
            out.println();

            for (MemoryBlock block : memory.getBlocks()) {
                out.printf(
                    "Name: %s%nStart: %s%nEnd: %s%n" +
                    "Size: 0x%x (%d bytes)%n" +
                    "Initialized: %s%nRead: %s%n" +
                    "Write: %s%nExecute: %s%n%n",
                    block.getName(),
                    block.getStart(),
                    block.getEnd(),
                    block.getSize(),
                    block.getSize(),
                    block.isInitialized(),
                    block.isRead(),
                    block.isWrite(),
                    block.isExecute()
                );
            }

            Address suspect = parseAddress("0xffffffc025e88c24");

            out.println("PREVIOUS DECOMPILER WARNING ADDRESS");
            out.println("===================================");
            out.println("Address: " + suspect);
            out.println(
                "Inside loaded memory: " + memory.contains(suspect)
            );

            MemoryBlock block = memory.getBlock(suspect);

            out.println(
                "Containing block: " +
                (block == null ? "NONE" : block.getName())
            );
        }
    }
}
