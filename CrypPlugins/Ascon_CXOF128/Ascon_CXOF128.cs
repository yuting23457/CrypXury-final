
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using CrypTool.Plugins.Ascon_CXOF128;
using System;
using System.ComponentModel;
using System.Text;
using System.Windows.Controls;

namespace CrypTool.Plugins.Ascon_CXOF128
{
    [PluginInfo(
        "Ascon_CXOF128",
        "Simulate Ascon-CXOF128 with message, customization string and variable output length",
        "Ascon_CXOF128/userdoc.xml",
        new[] { "Ascon_CXOF128/Images/AsconCXOF128.png" }
    )]
    [ComponentCategory(ComponentCategory.ToolsMisc)]

    public class Ascon_CXOF128 : ICrypComponent
    {
        private readonly Ascon_CXOF128Settings settings =
            new Ascon_CXOF128Settings();

        //  INPUT 

        [PropertyInfo(Direction.InputData, "Message", "", true)]
        public string Message { get; set; }

        [PropertyInfo(Direction.InputData, "Customization String", "", false)]
        public string Customization { get; set; }

        

        private string _msgEcho;
        private string _customizationEcho;
        private int _msgLen;
        private int _hashSize;
        private string _hashHex;
        private string _hashBytes;
        private string _parameters;
        private string _result;

        [PropertyInfo(Direction.OutputData, "Message (echo)", "", false)]
        public string MessageEcho
        {
            get => _msgEcho;
            private set { _msgEcho = value; OnPropertyChanged("MessageEcho"); }
        }

        [PropertyInfo(Direction.OutputData, "Customization (Echo)","Original customization string",false)]
        public string CustomizationEcho
        {
            get => _customizationEcho;
            private set
            {
                _customizationEcho = value;
                OnPropertyChanged(nameof(CustomizationEcho));
            }
        }

        [PropertyInfo(Direction.OutputData, "Message Length", "", false)]
        public int MessageLength
        {
            get => _msgLen;
            private set { _msgLen = value; OnPropertyChanged("MessageLength"); }
        }

        [PropertyInfo(Direction.OutputData, "Hash Size", "", false)]
        public int HashSize
        {
            get => _hashSize;
            private set { _hashSize = value; OnPropertyChanged("HashSize"); }
        }

        [PropertyInfo(Direction.OutputData, "Hash (hex)", "", false)]
        public string HashHex
        {
            get => _hashHex;
            private set { _hashHex = value; OnPropertyChanged("HashHex"); }
        }

        [PropertyInfo(Direction.OutputData, "Hash (byte[])", "", false)]
        public string HashBytes
        {
            get => _hashBytes;
            private set { _hashBytes = value; OnPropertyChanged("HashBytes"); }
        }

        [PropertyInfo(
            Direction.OutputData,"Parameters","Parameters used in the current Ascon-CXOF128 execution", false)]
         public string Parameters
            {
              get => _parameters;
                private set
                {
                    _parameters = value;
                    OnPropertyChanged(nameof(Parameters));
                }
            }
        [PropertyInfo(Direction.OutputData,"Result","Execution result of Ascon-CXOF128",false)]
        public string Result
        {
            get => _result;
            private set
            {
                _result = value;
                OnPropertyChanged(nameof(Result));
            }
        }





        private ulong[] S = new ulong[5];
        private const int RATE = 8;



        public void Execute()
        {
            byte[] M = Encoding.UTF8.GetBytes(Message ?? "");
            byte[] Z = Encoding.UTF8.GetBytes(Customization ?? "");

            Init();
            Absorb(Z);
            Domain();
            Absorb(M);

            byte[] outBytes = Squeeze(settings.OutputLength);

            // ===== Output =====

            MessageEcho = Message ?? "";
            CustomizationEcho = Customization ?? string.Empty;
            MessageLength = MessageEcho.Length;
            HashSize = settings.OutputLength;

            HashHex = BytesToHex(outBytes);

            StringBuilder sb = new StringBuilder();
            foreach (byte b in outBytes)
                sb.AppendFormat("{0:X2} ", b);

            HashBytes = sb.ToString();

            string customizationText =
                string.IsNullOrEmpty(CustomizationEcho)
                    ? "(empty)"
                    : CustomizationEcho;

            Parameters =
                "Ascon-CXOF128 Parameters:\n" +
                $"Customization String: {CustomizationEcho}\n" +
                $"Message Length: {MessageLength} characters\n" +
                $"Output Length: {HashSize} bytes\n" +
                $"Permutation Rounds: {settings.Rounds}";
            Result =
                "Ascon-CXOF128 output generated successfully.";
        }

        

        private void Init()
        {
            S[0] = 0x00400c0000000100UL;
            S[1] = 0;
            S[2] = 0;
            S[3] = 0;
            S[4] = 0;

            Permute(settings.Rounds);
        }

        

        private void Absorb(byte[] data)
        {
            int offset = 0;

            while (offset < data.Length)
            {
                ulong block = Load(data, offset);
                S[0] ^= block;

                offset += RATE;

                if (offset <= data.Length)
                    Permute(settings.Rounds);
            }

            ulong pad = 1UL << (8 * (data.Length % RATE));
            S[0] ^= pad;

            Permute(settings.Rounds);
        }

        

        private void Domain()
        {
            S[4] ^= 1;
        }

        

        private byte[] Squeeze(int len)
        {
            byte[] output = new byte[len];
            int offset = 0;

            while (offset < len)
            {
                ulong v = S[0];

                for (int i = 0; i < RATE && offset < len; i++)
                {
                    output[offset++] = (byte)(v & 0xFF);
                    v >>= 8;
                }

                if (offset < len)
                    Permute(settings.Rounds);
            }

            return output;
        }

        private void Permute(int rounds)
        {
            for (int r = 12 - rounds; r < 12; r++)
            {
                S[2] ^= (ulong)(0xF0 - r * 0x10 + r);

                S[0] ^= S[4];
                S[4] ^= S[3];
                S[2] ^= S[1];

                ulong t0 = ~S[0] & S[1];
                ulong t1 = ~S[1] & S[2];
                ulong t2 = ~S[2] & S[3];
                ulong t3 = ~S[3] & S[4];
                ulong t4 = ~S[4] & S[0];

                S[0] ^= t1;
                S[1] ^= t2;
                S[2] ^= t3;
                S[3] ^= t4;
                S[4] ^= t0;

                S[1] ^= S[0];
                S[0] ^= S[4];
                S[3] ^= S[2];
                S[2] = ~S[2];

                S[0] ^= Rot(S[0], 19) ^ Rot(S[0], 28);
                S[1] ^= Rot(S[1], 61) ^ Rot(S[1], 39);
                S[2] ^= Rot(S[2], 1) ^ Rot(S[2], 6);
                S[3] ^= Rot(S[3], 10) ^ Rot(S[3], 17);
                S[4] ^= Rot(S[4], 7) ^ Rot(S[4], 41);
            }
        }

       

        private ulong Load(byte[] d, int o)
        {
            ulong r = 0;
            for (int i = 0; i < RATE; i++)
                if (o + i < d.Length)
                    r |= ((ulong)d[o + i]) << (8 * i);
            return r;
        }

        private ulong Rot(ulong x, int n)
        {
            return (x >> n) | (x << (64 - n));
        }

        private string BytesToHex(byte[] d)
        {
            StringBuilder sb = new StringBuilder();
            foreach (byte b in d)
                sb.AppendFormat("{0:X2}", b);
            return sb.ToString();
        }



        public ISettings Settings => settings;
        public UserControl Presentation => null;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string n)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(n));

        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
    }
}