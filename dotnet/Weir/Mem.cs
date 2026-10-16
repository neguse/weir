using System;
using System.Runtime.InteropServices;

namespace Weir
{
    /// <summary>
    /// Unmanaged memory for the native objects. .NET uses NativeMemory; Unity (no NativeMemory
    /// in its profile) uses Marshal.AllocHGlobal with manual alignment.
    /// </summary>
    internal static unsafe class Mem
    {
    #if UNITY_5_3_OR_NEWER
        public static void* AlignedAlloc(nuint size, nuint alignment)
        {
            byte* raw = (byte*)Marshal.AllocHGlobal((nint)(size + alignment + (nuint)sizeof(IntPtr)));
            nuint aligned = ((nuint)raw + (nuint)sizeof(IntPtr) + alignment - 1) & ~(alignment - 1);
            *(byte**)(aligned - (nuint)sizeof(IntPtr)) = raw; /* the raw pointer, kept just below */
            return (void*)aligned;
        }

        public static void AlignedFree(void* p)
        {
            if (p != null) Marshal.FreeHGlobal((IntPtr)(*(byte**)((nuint)p - (nuint)sizeof(IntPtr))));
        }

        public static void* Alloc(nuint size) => (void*)Marshal.AllocHGlobal((nint)size);

        public static void Free(void* p)
        {
            if (p != null) Marshal.FreeHGlobal((IntPtr)p);
        }
    #else
        public static void* AlignedAlloc(nuint size, nuint alignment) => NativeMemory.AlignedAlloc(size, alignment);
        public static void AlignedFree(void* p) => NativeMemory.AlignedFree(p);
        public static void* Alloc(nuint size) => NativeMemory.Alloc(size);
        public static void Free(void* p) => NativeMemory.Free(p);
    #endif
    }
}
