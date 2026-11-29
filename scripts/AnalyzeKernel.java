
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.CancelledException;

public class AnalyzeKernel extends GhidraScript {

    private File outputDir;
    private String query;
    private int callDepth;
    private int maxDecompile;

    private final Map<String, Function> selectedFunctions =
        new LinkedHashMap<>();

    private final Set<String> seedFunctions =
        new LinkedHashSet<>();

    private final Set<String> matchedSymbolAddresses =
        new LinkedHashSet<>();

    private final Set<String> visitedEdges =
        new LinkedHashSet<>();

    private PrintWriter symbolsOut;
    private PrintWriter refsOut;
    private PrintWriter graphOut;
    private PrintWriter functionsOut;
    private PrintWriter decompileOut;
    private PrintWriter errorsOut;
    private PrintWriter memoryOut;

    @Override
    public void run() throws Exception {

        String[] args = getScriptArgs();

        query = args.length > 0 && !args[0].trim().isEmpty()
            ? args[0].trim()
            : "cred";

        String outputPath = args.length > 1
            ? args[1]
            : "/tmp/ghidra_kernel_report";

        callDepth = parseInt(args, 2, 2, 0, 10);
        maxDecompile = parseInt(args, 3, 100, 1, 10000);

        outputDir = new File(outputPath);

        if (!outputDir.exists() && !outputDir.mkdirs()) {
            throw new IOException(
                "Cannot create output directory: " + outputDir);
        }

        openReports();

        println("================================================");
        println("[START] Kernel analysis");
        println("[QUERY] " + query);
        println("[PROGRAM] " + currentProgram.getName());
        println("[OUTPUT] " + outputDir.getAbsolutePath());
        println("[CALL_DEPTH] " + callDepth);
        println("[MAX_DECOMPILE] " + maxDecompile);
        println("================================================");

        try {
            reportProgramMemory();
            findMatchingSymbols();
            findMatchingFunctions();
            expandCallGraph();
            writeCallGraphEdges();
            writeFunctionDisassembly();
            decompileSelectedFunctions();

            println("[DONE] Reports written to: "
                + outputDir.getAbsolutePath());

        } finally {
            closeReports();
        }
    }

    private int parseInt(
        String[] args,
        int index,
        int defaultValue,
        int min,
        int max
    ) {
        if (args.length <= index) {
            return defaultValue;
        }

        try {
            int value = Integer.parseInt(args[index]);
            return Math.max(min, Math.min(max, value));
        } catch (NumberFormatException e) {
            println("[WARN] Invalid integer argument " + index
                + "; using " + defaultValue);
            return defaultValue;
        }
    }

    private void openReports() throws IOException {

        symbolsOut = writer("symbols.csv");
        refsOut = writer("references.csv");
        graphOut = writer("callgraph.csv");
        functionsOut = writer("functions.txt");
        decompileOut = writer("decompiled.c");
        errorsOut = writer("errors.log");
        memoryOut = writer("memory_map.txt");

        symbolsOut.println(
            "name,address,symbol_type,matched_query");

        refsOut.println(
            "symbol_name,symbol_address,reference_type,"
            + "from_address,from_function");

        graphOut.println(
            "caller_name,caller_address,callee_name,callee_address,"
            + "edge_type");

        functionsOut.println(
            "KERNEL FUNCTION DISASSEMBLY");

        decompileOut.println(
            "/* Ghidra kernel decompilation report */");
    }

    private PrintWriter writer(String name) throws IOException {
        return new PrintWriter(
            new BufferedWriter(
                new FileWriter(new File(outputDir, name))));
    }

    private void closeReports() {
        if (symbolsOut != null) symbolsOut.close();
        if (refsOut != null) refsOut.close();
        if (graphOut != null) graphOut.close();
        if (functionsOut != null) functionsOut.close();
        if (decompileOut != null) decompileOut.close();
        if (errorsOut != null) errorsOut.close();
        if (memoryOut != null) memoryOut.close();
    }

    private String csv(String value) {
        if (value == null) return "\"\"";
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    private String functionKey(Function f) {
        return f.getEntryPoint().toString();
    }

    private void reportProgramMemory() {

        memoryOut.println("Program: " + currentProgram.getName());
        memoryOut.println("Language: "
            + currentProgram.getLanguageID());
        memoryOut.println("Compiler: "
            + currentProgram.getCompilerSpec().getCompilerSpecID());
        memoryOut.println("Image base: "
            + currentProgram.getImageBase());
        memoryOut.println();

        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            memoryOut.println(
                block.getName()
                + " start=" + block.getStart()
                + " end=" + block.getEnd()
                + " size=" + block.getSize()
                + " initialized=" + block.isInitialized()
                + " read=" + block.isRead()
                + " write=" + block.isWrite()
                + " execute=" + block.isExecute());
        }
    }

    private void findMatchingSymbols() {

        println("[1/5] Searching symbols...");

        SymbolIterator iterator =
            currentProgram.getSymbolTable().getAllSymbols(true);

        while (iterator.hasNext() && !monitor.isCancelled()) {

            Symbol symbol = iterator.next();
            String name = symbol.getName();

            if (name == null
                || !name.toLowerCase().contains(query.toLowerCase())) {
                continue;
            }

            Address address = symbol.getAddress();
            String addressText = address.toString();

            matchedSymbolAddresses.add(addressText);

            symbolsOut.println(
                csv(name) + ","
                + csv(addressText) + ","
                + csv(symbol.getSymbolType().toString()) + ","
                + csv(query));

            println("[SYMBOL] " + name + " @ " + addressText);

            reportReferencesToSymbol(symbol);
        }
    }

    private void reportReferencesToSymbol(Symbol symbol) {

        Address target = symbol.getAddress();

        ReferenceIterator references =
            currentProgram.getReferenceManager().getReferencesTo(target);

        while (references.hasNext() && !monitor.isCancelled()) {

            Reference reference = references.next();
            Address from = reference.getFromAddress();

            Function owner =
                currentProgram.getFunctionManager()
                    .getFunctionContaining(from);

            String ownerName =
                owner == null ? "<no-function>" : owner.getName();

            refsOut.println(
                csv(symbol.getName()) + ","
                + csv(target.toString()) + ","
                + csv(reference.getReferenceType().toString()) + ","
                + csv(from.toString()) + ","
                + csv(ownerName));

            if (owner != null) {
                addFunction(owner, true);
            }
        }
    }

    private void findMatchingFunctions() {

        println("[2/5] Searching function names...");

        FunctionIterator iterator =
            currentProgram.getFunctionManager().getFunctions(true);

        while (iterator.hasNext() && !monitor.isCancelled()) {

            Function function = iterator.next();
            String name = function.getName();

            if (name != null
                && name.toLowerCase().contains(query.toLowerCase())) {
                addFunction(function, true);

                println("[FUNCTION] " + name
                    + " @ " + function.getEntryPoint());
            }
        }

        println("[INFO] Initial target functions: "
            + seedFunctions.size());
    }

    private void addFunction(Function function, boolean seed) {

        if (function == null) return;

        String key = functionKey(function);

        selectedFunctions.putIfAbsent(key, function);

        if (seed) {
            seedFunctions.add(key);
        }
    }

    private void expandCallGraph() throws CancelledException {

        println("[3/5] Expanding call graph...");

        Deque<FunctionDepth> queue = new ArrayDeque<>();
        Set<String> expanded = new LinkedHashSet<>();

        for (String key : seedFunctions) {
            Function function = selectedFunctions.get(key);
            if (function != null) {
                queue.addLast(new FunctionDepth(function, 0));
            }
        }

        while (!queue.isEmpty() && !monitor.isCancelled()) {

            FunctionDepth item = queue.removeFirst();
            Function function = item.function;
            int depth = item.depth;
            String key = functionKey(function);

            if (!expanded.add(key)) {
                continue;
            }

            if (depth >= callDepth) {
                continue;
            }

            // Functions called by this function.
            try {
                Set<Function> callees =
                    function.getCalledFunctions(monitor);

                for (Function callee : callees) {
                    if (callee == null) continue;

                    addFunction(callee, false);
                    queue.addLast(
                        new FunctionDepth(callee, depth + 1));
                }

            } catch (CancelledException e) {
                throw e;
            } catch (Exception e) {
                logError("CALLS " + function.getName(), e);
            }

            // Functions that call this function.
            ReferenceIterator refs =
                currentProgram.getReferenceManager()
                    .getReferencesTo(function.getEntryPoint());

            while (refs.hasNext() && !monitor.isCancelled()) {

                Reference ref = refs.next();

                if (!ref.getReferenceType().isCall()) {
                    continue;
                }

                Function caller =
                    currentProgram.getFunctionManager()
                        .getFunctionContaining(ref.getFromAddress());

                if (caller == null) {
                    continue;
                }

                addFunction(caller, false);
                queue.addLast(
                    new FunctionDepth(caller, depth + 1));
            }
        }

        println("[INFO] Functions selected: "
            + selectedFunctions.size());
    }

    private void writeCallGraphEdges() {

        println("[4/5] Writing call graph...");

        for (Function function : selectedFunctions.values()) {

            if (monitor.isCancelled()) break;

            try {
                Set<Function> callees =
                    function.getCalledFunctions(monitor);

                for (Function callee : callees) {

                    if (callee == null) continue;

                    if (!selectedFunctions.containsKey(
                        functionKey(callee))) {
                        continue;
                    }

                    writeEdge(function, callee, "CALL");
                }

            } catch (Exception e) {
                logError("GRAPH " + function.getName(), e);
            }

            ReferenceIterator refs =
                currentProgram.getReferenceManager()
                    .getReferencesTo(function.getEntryPoint());

            while (refs.hasNext() && !monitor.isCancelled()) {

                Reference ref = refs.next();

                if (!ref.getReferenceType().isCall()) {
                    continue;
                }

                Function caller =
                    currentProgram.getFunctionManager()
                        .getFunctionContaining(ref.getFromAddress());

                if (caller != null
                    && selectedFunctions.containsKey(
                        functionKey(caller))) {
                    writeEdge(caller, function, "CALL_REFERENCE");
                }
            }
        }
    }

    private void writeEdge(
        Function caller,
        Function callee,
        String type
    ) {
        String key = functionKey(caller) + "->"
            + functionKey(callee) + ":" + type;

        if (!visitedEdges.add(key)) return;

        graphOut.println(
            csv(caller.getName()) + ","
            + csv(caller.getEntryPoint().toString()) + ","
            + csv(callee.getName()) + ","
            + csv(callee.getEntryPoint().toString()) + ","
            + csv(type));
    }

    private void writeFunctionDisassembly() {

        println("[5/5] Writing disassembly...");

        Listing listing = currentProgram.getListing();

        List<Function> functions =
            new ArrayList<>(selectedFunctions.values());

        Collections.sort(functions, new Comparator<Function>() {
            @Override
            public int compare(Function a, Function b) {
                return a.getEntryPoint().compareTo(b.getEntryPoint());
            }
        });

        for (Function function : functions) {

            if (monitor.isCancelled()) break;

            functionsOut.println();
            functionsOut.println("================================================");
            functionsOut.println(
                function.getName() + " @ " + function.getEntryPoint());
            functionsOut.println("Body: " + function.getBody());
            functionsOut.println("================================================");

            InstructionIterator instructions =
                listing.getInstructions(function.getBody(), true);

            while (instructions.hasNext() && !monitor.isCancelled()) {

                Instruction instruction = instructions.next();

                functionsOut.println(
                    instruction.getAddress() + "  "
                    + instruction.toString());
            }
        }
    }

    private void decompileSelectedFunctions() {

        println("[DECOMPILE] Starting selective decompilation...");

        DecompInterface decompiler = new DecompInterface();

        try {
            decompiler.openProgram(currentProgram);

            List<Function> targets =
                new ArrayList<>(selectedFunctions.values());

            // Search-matched functions and functions directly referenced
            // by matched symbols are inserted as seeds first.
            Collections.sort(targets, new Comparator<Function>() {
                @Override
                public int compare(Function a, Function b) {
                    boolean aSeed =
                        seedFunctions.contains(functionKey(a));
                    boolean bSeed =
                        seedFunctions.contains(functionKey(b));

                    if (aSeed != bSeed) {
                        return aSeed ? -1 : 1;
                    }

                    return a.getEntryPoint().compareTo(b.getEntryPoint());
                }
            });

            int count = 0;

            for (Function function : targets) {

                if (monitor.isCancelled()) break;
                if (count >= maxDecompile) break;
                if (function.isExternal()) continue;

                count++;

                println("[DECOMPILE] " + count + "/"
                    + maxDecompile + " "
                    + function.getName() + " @ "
                    + function.getEntryPoint());

                decompileOut.println();
                decompileOut.println(
                    "/* " + function.getName()
                    + " @ " + function.getEntryPoint() + " */");

                try {
                    DecompileResults result =
                        decompiler.decompileFunction(
                            function, 60, monitor);

                    if (result == null) {
                        errorsOut.println(
                            "[FAILED] " + function.getName()
                            + " @ " + function.getEntryPoint()
                            + " : null DecompileResults");
                        continue;
                    }

                    if (!result.decompileCompleted()) {
                        errorsOut.println(
                            "[FAILED] " + function.getName()
                            + " @ " + function.getEntryPoint()
                            + " : " + result.getErrorMessage());
                        continue;
                    }

                    if (result.getDecompiledFunction() == null) {
                        errorsOut.println(
                            "[FAILED] " + function.getName()
                            + " : no decompiled function");
                        continue;
                    }

                    String cCode =
                        result.getDecompiledFunction().getC();

                    decompileOut.println(
                        cCode == null
                            ? "/* No C output */"
                            : cCode);

                } catch (Exception e) {
                    logError(
                        "DECOMPILE " + function.getName()
                        + " @ " + function.getEntryPoint(), e);
                }
            }

            println("[DECOMPILE] Finished. Functions attempted: "
                + count);

        } finally {
            decompiler.dispose();
        }
    }

    private void logError(String context, Exception e) {

        String message = e.getMessage();

        errorsOut.println(
            "[" + context + "] "
            + e.getClass().getName()
            + ": " + (message == null ? "<no message>" : message));

        println("[WARN] " + context + " : "
            + (message == null ? e.getClass().getSimpleName() : message));
    }

    private static class FunctionDepth {

        final Function function;
        final int depth;

        FunctionDepth(Function function, int depth) {
            this.function = function;
            this.depth = depth;
        }
    }
}
