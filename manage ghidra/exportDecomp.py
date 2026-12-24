
#import ghidra's feature that translates Assembly to C.
from ghidra.app.decompiler import DecompInterface

#get path to the output file from file arguments. (using ghidra's builtin func)
out_path = getScriptArgs()[0]

#turn on ghidra's decompilation feature.
decomp = DecompInterface()
#work on the program that I already opened. 
decomp.openProgram(currentProgram)

#write each decompiled func to output file.
with open(out_path, "w") as f:

   #for each function in file.
    for func in currentProgram.getFunctionManager().getFunctions(True):

        #decompile function.
        result = decomp.decompileFunction(func, 30, monitor) #30s max on a function.

        #id decopilation copmplited - write function to output file.
        if result.decompileCompleted():
            f.write("// --- Function: " + func.getName() + " ---\n")
            f.write(result.getDecompiledFunction().getC() + "\n\n")

#close translator.
decomp.dispose()