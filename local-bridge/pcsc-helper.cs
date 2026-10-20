// PC/SC helper for the comXplorer PC/SC bridge (pcsc-bridge.mjs).
//
// Browsers cannot reach smart card readers, so the bridge loads this file
// with PowerShell's Add-Type and calls Helper.Run(port): the helper connects
// back to the bridge on 127.0.0.1:port and answers one JSON request per line
// with one JSON response per line. It talks to the system's smart card
// service through the PC/SC API:
//   Windows  winscard.dll       (built into Windows, internal and USB readers)
//   Linux    libpcsclite.so.1   (pcsc-lite, the pcscd service)
//
// Written for C# 5 so that the compiler of Windows PowerShell 5.1 accepts it
// as well as PowerShell 7: no string interpolation, no ?. operator.
//
// Requests:  {"id":1,"cmd":"list"}
//            {"id":2,"cmd":"connect","reader":"...","protocol":"any|t0|t1","share":"shared|exclusive"}
//            {"id":3,"cmd":"transmit","apdu":"00A4000C023F00"}
//            {"id":4,"cmd":"reset","cold":"false"}
//            {"id":5,"cmd":"disconnect","disposition":"leave|reset|unpower"}
// Responses: {"id":1,"ok":true,...} or {"id":1,"ok":false,"error":"SCARD_E_...","code":"0x8010...","message":"..."}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace CardTracePcsc
{
    public class PcscException : Exception
    {
        public uint Code;
        public PcscException(uint code, string where) : base(where) { Code = code; }
    }

    public class ReaderState
    {
        public string Name;
        public uint State;
        public byte[] Atr;
    }

    /// The PC/SC calls the helper makes, in the platform's own type sizes.
    public abstract class PcscApi
    {
        public abstract uint EstablishContext(out IntPtr context);
        public abstract uint ReleaseContext(IntPtr context);
        public abstract uint ListReaders(IntPtr context, out string[] readers);
        /// Current state of every reader, without waiting (dwCurrentState UNAWARE, timeout 0).
        public abstract uint GetStatus(IntPtr context, ReaderState[] readers);
        public abstract uint Connect(IntPtr context, string reader, uint share, uint protocols, out IntPtr card, out uint activeProtocol);
        public abstract uint Reconnect(IntPtr card, uint share, uint protocols, uint initialization, out uint activeProtocol);
        public abstract uint Disconnect(IntPtr card, uint disposition);
        public abstract uint Transmit(IntPtr card, uint protocol, byte[] command, out byte[] response);

        public static PcscApi ForThisPlatform()
        {
            if (Path.DirectorySeparatorChar == '\\') return new WindowsPcsc();
            return new PcscLite();
        }

        protected static int Align(int size, int to) { return (size + to - 1) / to * to; }
    }

    // ---- Windows: winscard.dll, 32-bit DWORD / LONG, UTF-16 reader names, 36-byte ATR buffer

    internal static class WinScard
    {
        [DllImport("winscard.dll")]
        public static extern int SCardEstablishContext(uint dwScope, IntPtr pvReserved1, IntPtr pvReserved2, out IntPtr phContext);
        [DllImport("winscard.dll")]
        public static extern int SCardReleaseContext(IntPtr hContext);
        [DllImport("winscard.dll", EntryPoint = "SCardListReadersW", CharSet = CharSet.Unicode)]
        public static extern int SCardListReaders(IntPtr hContext, string mszGroups, byte[] mszReaders, ref uint pcchReaders);
        [DllImport("winscard.dll", EntryPoint = "SCardGetStatusChangeW")]
        public static extern int SCardGetStatusChange(IntPtr hContext, uint dwTimeout, IntPtr rgReaderStates, uint cReaders);
        [DllImport("winscard.dll", EntryPoint = "SCardConnectW", CharSet = CharSet.Unicode)]
        public static extern int SCardConnect(IntPtr hContext, string szReader, uint dwShareMode, uint dwPreferredProtocols, out IntPtr phCard, out uint pdwActiveProtocol);
        [DllImport("winscard.dll")]
        public static extern int SCardReconnect(IntPtr hCard, uint dwShareMode, uint dwPreferredProtocols, uint dwInitialization, out uint pdwActiveProtocol);
        [DllImport("winscard.dll")]
        public static extern int SCardDisconnect(IntPtr hCard, uint dwDisposition);
        [DllImport("winscard.dll")]
        public static extern int SCardTransmit(IntPtr hCard, IntPtr pioSendPci, byte[] pbSendBuffer, uint cbSendLength, IntPtr pioRecvPci, byte[] pbRecvBuffer, ref uint pcbRecvLength);
    }

    public class WindowsPcsc : PcscApi
    {
        const int AtrSize = 36;

        public override uint EstablishContext(out IntPtr context)
        {
            return (uint)WinScard.SCardEstablishContext(Helper.SCOPE_SYSTEM, IntPtr.Zero, IntPtr.Zero, out context);
        }

        public override uint ReleaseContext(IntPtr context) { return (uint)WinScard.SCardReleaseContext(context); }

        public override uint ListReaders(IntPtr context, out string[] readers)
        {
            readers = new string[0];
            uint length = 0;
            uint rc = (uint)WinScard.SCardListReaders(context, null, null, ref length);
            if (rc != 0) return rc;
            // The length counts UTF-16 characters.
            byte[] buffer = new byte[2 * length];
            rc = (uint)WinScard.SCardListReaders(context, null, buffer, ref length);
            if (rc != 0) return rc;
            readers = Helper.SplitMultiString(Encoding.Unicode.GetString(buffer, 0, (int)Math.Min(2 * length, (uint)buffer.Length)));
            return 0;
        }

        public override uint GetStatus(IntPtr context, ReaderState[] readers)
        {
            int ptr = IntPtr.Size;
            int offState = 2 * ptr, offEvent = offState + 4, offAtrLen = offState + 8, offAtr = offState + 12;
            int size = Align(offAtr + AtrSize, ptr);
            IntPtr block = Marshal.AllocHGlobal(size * readers.Length);
            IntPtr[] names = new IntPtr[readers.Length];
            try
            {
                for (int i = 0; i < readers.Length; i++)
                {
                    IntPtr entry = block + i * size;
                    for (int b = 0; b < size; b++) Marshal.WriteByte(entry, b, 0);
                    names[i] = Marshal.StringToHGlobalUni(readers[i].Name);
                    Marshal.WriteIntPtr(entry, 0, names[i]);
                }
                uint rc = (uint)WinScard.SCardGetStatusChange(context, 0, block, (uint)readers.Length);
                if (rc != 0) return rc;
                for (int i = 0; i < readers.Length; i++)
                {
                    IntPtr entry = block + i * size;
                    // The high word of dwEventState counts the insertions and removals.
                    readers[i].State = (uint)Marshal.ReadInt32(entry, offEvent) & 0xFFFF;
                    int atrLength = Math.Min(Marshal.ReadInt32(entry, offAtrLen), AtrSize);
                    readers[i].Atr = new byte[Math.Max(atrLength, 0)];
                    Marshal.Copy(entry + offAtr, readers[i].Atr, 0, readers[i].Atr.Length);
                }
                return 0;
            }
            finally
            {
                foreach (IntPtr name in names) if (name != IntPtr.Zero) Marshal.FreeHGlobal(name);
                Marshal.FreeHGlobal(block);
            }
        }

        public override uint Connect(IntPtr context, string reader, uint share, uint protocols, out IntPtr card, out uint activeProtocol)
        {
            return (uint)WinScard.SCardConnect(context, reader, share, protocols, out card, out activeProtocol);
        }

        public override uint Reconnect(IntPtr card, uint share, uint protocols, uint initialization, out uint activeProtocol)
        {
            return (uint)WinScard.SCardReconnect(card, share, protocols, initialization, out activeProtocol);
        }

        public override uint Disconnect(IntPtr card, uint disposition) { return (uint)WinScard.SCardDisconnect(card, disposition); }

        public override uint Transmit(IntPtr card, uint protocol, byte[] command, out byte[] response)
        {
            // SCARD_IO_REQUEST { DWORD dwProtocol; DWORD cbPciLength; }
            IntPtr pci = Marshal.AllocHGlobal(8);
            try
            {
                Marshal.WriteInt32(pci, 0, (int)protocol);
                Marshal.WriteInt32(pci, 4, 8);
                byte[] buffer = new byte[Helper.MAX_RESPONSE];
                uint length = (uint)buffer.Length;
                uint rc = (uint)WinScard.SCardTransmit(card, pci, command, (uint)command.Length, IntPtr.Zero, buffer, ref length);
                response = rc == 0 ? Helper.Slice(buffer, (int)length) : new byte[0];
                return rc;
            }
            finally { Marshal.FreeHGlobal(pci); }
        }
    }

    // ---- Linux: pcsc-lite, DWORD / LONG are C unsigned long / long (pointer sized), UTF-8 names, 33-byte ATR buffer

    internal static class PcscLiteNative
    {
        const string Lib = "libpcsclite.so.1";
        [DllImport(Lib)]
        public static extern IntPtr SCardEstablishContext(UIntPtr dwScope, IntPtr pvReserved1, IntPtr pvReserved2, out IntPtr phContext);
        [DllImport(Lib)]
        public static extern IntPtr SCardReleaseContext(IntPtr hContext);
        [DllImport(Lib)]
        public static extern IntPtr SCardListReaders(IntPtr hContext, IntPtr mszGroups, byte[] mszReaders, ref UIntPtr pcchReaders);
        [DllImport(Lib)]
        public static extern IntPtr SCardGetStatusChange(IntPtr hContext, UIntPtr dwTimeout, IntPtr rgReaderStates, UIntPtr cReaders);
        [DllImport(Lib)]
        public static extern IntPtr SCardConnect(IntPtr hContext, byte[] szReader, UIntPtr dwShareMode, UIntPtr dwPreferredProtocols, out IntPtr phCard, out UIntPtr pdwActiveProtocol);
        [DllImport(Lib)]
        public static extern IntPtr SCardReconnect(IntPtr hCard, UIntPtr dwShareMode, UIntPtr dwPreferredProtocols, UIntPtr dwInitialization, out UIntPtr pdwActiveProtocol);
        [DllImport(Lib)]
        public static extern IntPtr SCardDisconnect(IntPtr hCard, UIntPtr dwDisposition);
        [DllImport(Lib)]
        public static extern IntPtr SCardTransmit(IntPtr hCard, IntPtr pioSendPci, byte[] pbSendBuffer, UIntPtr cbSendLength, IntPtr pioRecvPci, byte[] pbRecvBuffer, ref UIntPtr pcbRecvLength);
    }

    public class PcscLite : PcscApi
    {
        const int AtrSize = 33;

        // LONG return codes are 64-bit on 64-bit Linux; the PC/SC codes live in the low 32 bits.
        static uint Rc(IntPtr rc) { return (uint)(rc.ToInt64() & 0xFFFFFFFF); }
        static UIntPtr D(uint value) { return new UIntPtr(value); }

        static byte[] Utf8z(string text)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(text);
            byte[] z = new byte[bytes.Length + 1];
            Array.Copy(bytes, z, bytes.Length);
            return z;
        }

        static void WriteDword(IntPtr p, int offset, uint value)
        {
            if (IntPtr.Size == 8) Marshal.WriteInt64(p, offset, value); else Marshal.WriteInt32(p, offset, (int)value);
        }

        static uint ReadDword(IntPtr p, int offset)
        {
            return IntPtr.Size == 8 ? (uint)(Marshal.ReadInt64(p, offset) & 0xFFFFFFFF) : (uint)Marshal.ReadInt32(p, offset);
        }

        public override uint EstablishContext(out IntPtr context)
        {
            return Rc(PcscLiteNative.SCardEstablishContext(D(Helper.SCOPE_SYSTEM), IntPtr.Zero, IntPtr.Zero, out context));
        }

        public override uint ReleaseContext(IntPtr context) { return Rc(PcscLiteNative.SCardReleaseContext(context)); }

        public override uint ListReaders(IntPtr context, out string[] readers)
        {
            readers = new string[0];
            UIntPtr length = UIntPtr.Zero;
            uint rc = Rc(PcscLiteNative.SCardListReaders(context, IntPtr.Zero, null, ref length));
            if (rc != 0) return rc;
            byte[] buffer = new byte[(int)length.ToUInt64()];
            rc = Rc(PcscLiteNative.SCardListReaders(context, IntPtr.Zero, buffer, ref length));
            if (rc != 0) return rc;
            int used = (int)Math.Min(length.ToUInt64(), (ulong)buffer.Length);
            readers = Helper.SplitMultiString(Encoding.UTF8.GetString(buffer, 0, used));
            return 0;
        }

        public override uint GetStatus(IntPtr context, ReaderState[] readers)
        {
            int ptr = IntPtr.Size;
            int offState = 2 * ptr, offEvent = 3 * ptr, offAtrLen = 4 * ptr, offAtr = 5 * ptr;
            int size = Align(offAtr + AtrSize, ptr);
            IntPtr block = Marshal.AllocHGlobal(size * readers.Length);
            IntPtr[] names = new IntPtr[readers.Length];
            try
            {
                for (int i = 0; i < readers.Length; i++)
                {
                    IntPtr entry = block + i * size;
                    for (int b = 0; b < size; b++) Marshal.WriteByte(entry, b, 0);
                    byte[] name = Utf8z(readers[i].Name);
                    names[i] = Marshal.AllocHGlobal(name.Length);
                    Marshal.Copy(name, 0, names[i], name.Length);
                    Marshal.WriteIntPtr(entry, 0, names[i]);
                    WriteDword(entry, offState, 0);
                }
                uint rc = Rc(PcscLiteNative.SCardGetStatusChange(context, D(0), block, D((uint)readers.Length)));
                if (rc != 0) return rc;
                for (int i = 0; i < readers.Length; i++)
                {
                    IntPtr entry = block + i * size;
                    readers[i].State = ReadDword(entry, offEvent) & 0xFFFF;
                    int atrLength = (int)Math.Min(ReadDword(entry, offAtrLen), (uint)AtrSize);
                    readers[i].Atr = new byte[atrLength];
                    Marshal.Copy(entry + offAtr, readers[i].Atr, 0, atrLength);
                }
                return 0;
            }
            finally
            {
                foreach (IntPtr name in names) if (name != IntPtr.Zero) Marshal.FreeHGlobal(name);
                Marshal.FreeHGlobal(block);
            }
        }

        public override uint Connect(IntPtr context, string reader, uint share, uint protocols, out IntPtr card, out uint activeProtocol)
        {
            UIntPtr active;
            uint rc = Rc(PcscLiteNative.SCardConnect(context, Utf8z(reader), D(share), D(protocols), out card, out active));
            activeProtocol = (uint)active.ToUInt64();
            return rc;
        }

        public override uint Reconnect(IntPtr card, uint share, uint protocols, uint initialization, out uint activeProtocol)
        {
            UIntPtr active;
            uint rc = Rc(PcscLiteNative.SCardReconnect(card, D(share), D(protocols), D(initialization), out active));
            activeProtocol = (uint)active.ToUInt64();
            return rc;
        }

        public override uint Disconnect(IntPtr card, uint disposition) { return Rc(PcscLiteNative.SCardDisconnect(card, D(disposition))); }

        public override uint Transmit(IntPtr card, uint protocol, byte[] command, out byte[] response)
        {
            // SCARD_IO_REQUEST { unsigned long dwProtocol; unsigned long cbPciLength; }
            int ptr = IntPtr.Size;
            IntPtr pci = Marshal.AllocHGlobal(2 * ptr);
            try
            {
                WriteDword(pci, 0, protocol);
                WriteDword(pci, ptr, (uint)(2 * ptr));
                byte[] buffer = new byte[Helper.MAX_RESPONSE];
                UIntPtr length = new UIntPtr((uint)buffer.Length);
                uint rc = Rc(PcscLiteNative.SCardTransmit(card, pci, command, D((uint)command.Length), IntPtr.Zero, buffer, ref length));
                response = rc == 0 ? Helper.Slice(buffer, (int)length.ToUInt64()) : new byte[0];
                return rc;
            }
            finally { Marshal.FreeHGlobal(pci); }
        }
    }

    // ---- The request loop

    public static class Helper
    {
        public const uint SCOPE_SYSTEM = 2;
        public const uint SHARE_EXCLUSIVE = 1, SHARE_SHARED = 2;
        public const uint PROTOCOL_T0 = 1, PROTOCOL_T1 = 2, PROTOCOL_RAW = 4;
        public const uint LEAVE_CARD = 0, RESET_CARD = 1, UNPOWER_CARD = 2;
        /// Largest extended-length response (65536 data bytes) plus the status word.
        public const int MAX_RESPONSE = 65538;

        const uint STATE_UNAVAILABLE = 0x8, STATE_EMPTY = 0x10, STATE_PRESENT = 0x20,
                   STATE_EXCLUSIVE = 0x80, STATE_INUSE = 0x100, STATE_MUTE = 0x200;

        static readonly Dictionary<uint, string[]> Errors = new Dictionary<uint, string[]>
        {
            { 0x80100002, new[] { "SCARD_E_CANCELLED", "The action was cancelled." } },
            { 0x80100003, new[] { "SCARD_E_INVALID_HANDLE", "The connection to the card is no longer valid." } },
            { 0x80100004, new[] { "SCARD_E_INVALID_PARAMETER", "A parameter was refused by the smart card service." } },
            { 0x80100008, new[] { "SCARD_E_INSUFFICIENT_BUFFER", "The response is longer than the receive buffer." } },
            { 0x80100009, new[] { "SCARD_E_UNKNOWN_READER", "The reader is not known to the smart card service (unplugged?)." } },
            { 0x8010000A, new[] { "SCARD_E_TIMEOUT", "The smart card service timed out." } },
            { 0x8010000B, new[] { "SCARD_E_SHARING_VIOLATION", "Another application holds the card exclusively." } },
            { 0x8010000C, new[] { "SCARD_E_NO_SMARTCARD", "There is no card in the reader." } },
            { 0x8010000D, new[] { "SCARD_E_UNKNOWN_CARD", "The card is not recognized." } },
            { 0x8010000F, new[] { "SCARD_E_PROTO_MISMATCH", "The card does not support the requested protocol." } },
            { 0x80100010, new[] { "SCARD_E_NOT_READY", "The reader or the card is not ready." } },
            { 0x80100011, new[] { "SCARD_E_INVALID_VALUE", "A value was refused by the smart card service." } },
            { 0x80100013, new[] { "SCARD_F_COMM_ERROR", "Communication error with the reader." } },
            { 0x80100016, new[] { "SCARD_E_NOT_TRANSACTED", "The reader could not exchange the APDU with the card." } },
            { 0x80100017, new[] { "SCARD_E_READER_UNAVAILABLE", "The reader is not available (unplugged?)." } },
            { 0x8010001D, new[] { "SCARD_E_NO_SERVICE", "The smart card service is not running (on Windows it stops while no reader is plugged in)." } },
            { 0x8010001E, new[] { "SCARD_E_SERVICE_STOPPED", "The smart card service stopped." } },
            { 0x8010002E, new[] { "SCARD_E_NO_READERS_AVAILABLE", "No reader is plugged in." } },
            { 0x80100065, new[] { "SCARD_W_UNRESPONSIVE_CARD", "The card does not answer the reset (inserted the wrong way?)." } },
            { 0x80100066, new[] { "SCARD_W_UNPOWERED_CARD", "The card is not powered." } },
            { 0x80100068, new[] { "SCARD_W_RESET_CARD", "The card was reset by another application." } },
            { 0x80100069, new[] { "SCARD_W_REMOVED_CARD", "The card was removed." } },
            { 0x8010006A, new[] { "SCARD_W_SECURITY_VIOLATION", "The smart card service refused access (on Linux, check the polkit rules of pcscd)." } },
        };

        static PcscApi api;
        static IntPtr context = IntPtr.Zero;
        static IntPtr card = IntPtr.Zero;
        static string cardReader = "";
        static uint cardProtocol, cardShare = SHARE_SHARED, cardProtocols = PROTOCOL_T0 | PROTOCOL_T1;

        public static int Run(int port)
        {
            api = PcscApi.ForThisPlatform();
            using (TcpClient client = new TcpClient())
            {
                client.NoDelay = true;
                client.Connect("127.0.0.1", port);
                NetworkStream stream = client.GetStream();
                StreamReader reader = new StreamReader(stream, new UTF8Encoding(false));
                StreamWriter writer = new StreamWriter(stream, new UTF8Encoding(false));
                writer.NewLine = "\n";
                writer.AutoFlush = true;
                writer.WriteLine("{\"ready\":true,\"platform\":" + Json(api is WindowsPcsc ? "windows" : "pcsc-lite") + "}");
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Trim().Length == 0) continue;
                    writer.WriteLine(Handle(line));
                }
            }
            DropCard(LEAVE_CARD);
            DropContext();
            return 0;
        }

        static string Handle(string line)
        {
            Dictionary<string, string> request = ParseFlatJson(line);
            string id = Get(request, "id", "0");
            try
            {
                string cmd = Get(request, "cmd", "");
                string body;
                if (cmd == "list") body = List();
                else if (cmd == "connect") body = Connect(Get(request, "reader", ""), Get(request, "protocol", "any"), Get(request, "share", "shared"));
                else if (cmd == "transmit") body = Transmit(Get(request, "apdu", ""));
                else if (cmd == "reset") body = Reset(Get(request, "cold", "false") == "true");
                else if (cmd == "disconnect") body = Disconnect(Get(request, "disposition", "leave"));
                else throw new ArgumentException("unknown command '" + cmd + "'");
                return "{\"id\":" + id + ",\"ok\":true" + (body.Length > 0 ? "," + body : "") + "}";
            }
            catch (PcscException e)
            {
                string[] known;
                if (!Errors.TryGetValue(e.Code, out known)) known = new[] { "SCARD_ERROR", "PC/SC error." };
                return "{\"id\":" + id + ",\"ok\":false,\"error\":" + Json(known[0]) + ",\"code\":" + Json("0x" + e.Code.ToString("X8"))
                    + ",\"message\":" + Json(known[1] + " (" + e.Message + ")") + "}";
            }
            catch (Exception e)
            {
                return "{\"id\":" + id + ",\"ok\":false,\"error\":\"HELPER_ERROR\",\"message\":" + Json(e.Message) + "}";
            }
        }

        // -- Context: re-established whenever the smart card service went away (Windows
        //    stops it when the last reader is unplugged and starts it again on the next one).

        static bool IsServiceGone(uint rc)
        {
            return rc == 0x8010001D || rc == 0x8010001E || rc == 0x80100003;
        }

        static void EnsureContext()
        {
            if (context != IntPtr.Zero) return;
            IntPtr ctx;
            uint rc = api.EstablishContext(out ctx);
            if (rc != 0) throw new PcscException(rc, "SCardEstablishContext");
            context = ctx;
        }

        static void DropContext()
        {
            if (context == IntPtr.Zero) return;
            DropCard(LEAVE_CARD);
            api.ReleaseContext(context);
            context = IntPtr.Zero;
        }

        static void DropCard(uint disposition)
        {
            if (card == IntPtr.Zero) return;
            api.Disconnect(card, disposition);
            card = IntPtr.Zero;
            cardReader = "";
        }

        static string List()
        {
            ReaderState[] states;
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    states = ReadStates();
                    break;
                }
                catch (PcscException e)
                {
                    if (IsServiceGone(e.Code)) DropContext();
                    // A reader unplugged between the list and its state, or a service that restarted: read again.
                    if (attempt == 0 && (IsServiceGone(e.Code) || e.Code == 0x80100009 || e.Code == 0x80100017)) continue;
                    // No service at all: on Windows it only runs while a reader is plugged in.
                    if (e.Code == 0x8010001D || e.Code == 0x8010001E) return "\"readers\":[],\"service\":false";
                    throw;
                }
            }
            StringBuilder sb = new StringBuilder("\"readers\":[");
            for (int i = 0; i < states.Length; i++)
            {
                ReaderState r = states[i];
                string cardState = (r.State & STATE_MUTE) != 0 ? "mute"
                    : (r.State & STATE_PRESENT) != 0 ? "present"
                    : (r.State & STATE_EMPTY) != 0 ? "empty"
                    : (r.State & STATE_UNAVAILABLE) != 0 ? "unavailable"
                    : "unknown";
                if (i > 0) sb.Append(',');
                sb.Append("{\"name\":").Append(Json(r.Name))
                  .Append(",\"card\":").Append(Json(cardState))
                  .Append(",\"inUse\":").Append((r.State & STATE_INUSE) != 0 ? "true" : "false")
                  .Append(",\"exclusive\":").Append((r.State & STATE_EXCLUSIVE) != 0 ? "true" : "false")
                  .Append(",\"atr\":").Append(Json(ToHex(r.Atr)))
                  .Append(",\"state\":").Append(r.State)
                  .Append('}');
            }
            return sb.Append("],\"service\":true").ToString();
        }

        static ReaderState[] ReadStates()
        {
            EnsureContext();
            string[] names;
            uint rc = api.ListReaders(context, out names);
            if (rc == 0x8010002E) return new ReaderState[0];
            if (rc != 0) throw new PcscException(rc, "SCardListReaders");
            ReaderState[] states = new ReaderState[names.Length];
            for (int i = 0; i < names.Length; i++) { states[i] = new ReaderState(); states[i].Name = names[i]; states[i].Atr = new byte[0]; }
            if (states.Length == 0) return states;
            rc = api.GetStatus(context, states);
            if (rc != 0) throw new PcscException(rc, "SCardGetStatusChange");
            return states;
        }

        static byte[] AtrOf(string reader)
        {
            foreach (ReaderState r in ReadStates()) if (r.Name == reader) return r.Atr;
            return new byte[0];
        }

        static string ProtocolName(uint protocol)
        {
            return protocol == PROTOCOL_T0 ? "T=0" : protocol == PROTOCOL_T1 ? "T=1" : protocol == PROTOCOL_RAW ? "RAW" : "0x" + protocol.ToString("X");
        }

        static string CardBody()
        {
            byte[] atr = new byte[0];
            try { atr = AtrOf(cardReader); } catch (PcscException) { }
            return "\"reader\":" + Json(cardReader) + ",\"protocol\":" + Json(ProtocolName(cardProtocol)) + ",\"atr\":" + Json(ToHex(atr));
        }

        static string Connect(string reader, string protocol, string share)
        {
            if (reader.Length == 0) throw new ArgumentException("no reader given");
            DropCard(LEAVE_CARD);
            cardProtocols = protocol == "t0" ? PROTOCOL_T0 : protocol == "t1" ? PROTOCOL_T1 : PROTOCOL_T0 | PROTOCOL_T1;
            cardShare = share == "exclusive" ? SHARE_EXCLUSIVE : SHARE_SHARED;
            for (int attempt = 0; ; attempt++)
            {
                EnsureContext();
                IntPtr handle;
                uint active;
                uint rc = api.Connect(context, reader, cardShare, cardProtocols, out handle, out active);
                if (rc != 0 && attempt == 0 && IsServiceGone(rc)) { DropContext(); continue; }
                if (rc != 0) throw new PcscException(rc, "SCardConnect");
                card = handle;
                cardReader = reader;
                cardProtocol = active;
                return CardBody();
            }
        }

        static void RequireCard()
        {
            if (card == IntPtr.Zero) throw new PcscException(0x80100003, "no card connected");
        }

        static string Transmit(string apduHex)
        {
            RequireCard();
            byte[] command = FromHex(apduHex);
            if (command.Length < 4) throw new ArgumentException("an APDU has at least 4 bytes (CLA INS P1 P2)");
            byte[] response;
            Stopwatch watch = Stopwatch.StartNew();
            uint rc = api.Transmit(card, cardProtocol, command, out response);
            watch.Stop();
            if (rc == 0x80100068)
            {
                // Reset by another application: pick the card up again so that the next
                // APDU goes through, and report the reset for this one.
                uint active;
                if (api.Reconnect(card, cardShare, cardProtocols, LEAVE_CARD, out active) == 0) cardProtocol = active;
            }
            else if (rc == 0x80100069 || rc == 0x80100003 || rc == 0x80100017 || rc == 0x80100009)
            {
                card = IntPtr.Zero;
                cardReader = "";
            }
            if (rc != 0) throw new PcscException(rc, "SCardTransmit");
            return "\"response\":" + Json(ToHex(response)) + ",\"ms\":" + watch.Elapsed.TotalMilliseconds.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture);
        }

        static string Reset(bool cold)
        {
            RequireCard();
            uint active;
            uint rc = api.Reconnect(card, cardShare, cardProtocols, cold ? UNPOWER_CARD : RESET_CARD, out active);
            if (rc != 0) throw new PcscException(rc, "SCardReconnect");
            cardProtocol = active;
            return CardBody();
        }

        static string Disconnect(string disposition)
        {
            DropCard(disposition == "reset" ? RESET_CARD : disposition == "unpower" ? UNPOWER_CARD : LEAVE_CARD);
            return "";
        }

        // -- Small helpers: hex, multi-strings, flat JSON

        public static byte[] Slice(byte[] buffer, int length)
        {
            byte[] result = new byte[Math.Max(0, Math.Min(length, buffer.Length))];
            Array.Copy(buffer, result, result.Length);
            return result;
        }

        public static string[] SplitMultiString(string text)
        {
            List<string> names = new List<string>();
            foreach (string part in text.Split('\0')) if (part.Length > 0) names.Add(part);
            return names.ToArray();
        }

        static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            foreach (byte b in bytes) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        static byte[] FromHex(string hex)
        {
            StringBuilder clean = new StringBuilder();
            foreach (char c in hex) if (!char.IsWhiteSpace(c)) clean.Append(c);
            if (clean.Length % 2 != 0) throw new ArgumentException("odd number of hex digits");
            byte[] bytes = new byte[clean.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(clean.ToString(2 * i, 2), 16);
            return bytes;
        }

        static string Json(string text)
        {
            StringBuilder sb = new StringBuilder("\"");
            foreach (char c in text)
            {
                if (c == '"' || c == '\\') sb.Append('\\').Append(c);
                else if (c < 0x20 || c > 0x7E) sb.Append("\\u").Append(((int)c).ToString("x4"));
                else sb.Append(c);
            }
            return sb.Append('"').ToString();
        }

        static string Get(Dictionary<string, string> map, string key, string fallback)
        {
            string value;
            return map.TryGetValue(key, out value) ? value : fallback;
        }

        /// Reads a one-level JSON object of string, number and boolean values - all the requests are.
        static Dictionary<string, string> ParseFlatJson(string json)
        {
            Dictionary<string, string> map = new Dictionary<string, string>();
            int i = json.IndexOf('{') + 1;
            while (i > 0 && i < json.Length)
            {
                while (i < json.Length && (char.IsWhiteSpace(json[i]) || json[i] == ',')) i++;
                if (i >= json.Length || json[i] == '}') break;
                string key = ReadString(json, ref i);
                while (i < json.Length && (char.IsWhiteSpace(json[i]) || json[i] == ':')) i++;
                string value;
                if (i < json.Length && json[i] == '"') value = ReadString(json, ref i);
                else
                {
                    int start = i;
                    while (i < json.Length && json[i] != ',' && json[i] != '}') i++;
                    value = json.Substring(start, i - start).Trim();
                }
                map[key] = value;
            }
            return map;
        }

        static string ReadString(string json, ref int i)
        {
            if (json[i] != '"') throw new ArgumentException("malformed request");
            StringBuilder sb = new StringBuilder();
            for (i++; i < json.Length && json[i] != '"'; i++)
            {
                char c = json[i];
                if (c != '\\') { sb.Append(c); continue; }
                char e = json[++i];
                if (e == 'u') { sb.Append((char)Convert.ToInt32(json.Substring(i + 1, 4), 16)); i += 4; }
                else if (e == 'n') sb.Append('\n');
                else if (e == 't') sb.Append('\t');
                else if (e == 'r') sb.Append('\r');
                else if (e == 'b') sb.Append('\b');
                else if (e == 'f') sb.Append('\f');
                else sb.Append(e);
            }
            i++;
            return sb.ToString();
        }
    }
}
