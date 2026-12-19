/*
   Copyright CrypTool 2 Team <ct2contact@cryptool.org>

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Controls;

namespace CrypTool.Plugins.AttackSimulator
{
    [Author("CrypXury", "CrypXury", "CrypXury", "https://cryptool.org")]
    [PluginInfo(
        "Attack Injection Framework",
        "Universal protocol attack simulation framework",
        "AttackSimulator/userdoc.xml",
        new[] { "AttackSimulator/images/eve.png" }
    )]
    [ComponentCategory(ComponentCategory.Protocols)]

    public class AttackSimulator : ICrypComponent
    {
        // ============================================================
        // SETTINGS
        // ============================================================

        private readonly AttackSimulatorSettings settings =
            new AttackSimulatorSettings();

        public ISettings Settings => settings;

        // ============================================================
        // PACKET HISTORY
        // ============================================================

        private static readonly List<string>
            PacketHistory = new List<string>();

        // ============================================================
        // TEXT INPUT
        // ============================================================

        private string textInput;

        [PropertyInfo(
            Direction.InputData,
            "Text Input",
            "Text packet input",
            false)]
        public string TextInput
        {
            get => textInput;
            set => textInput = value;
        }

        // ============================================================
        // BINARY INPUT
        // ============================================================

        private byte[] binaryInput;

        [PropertyInfo(
            Direction.InputData,
            "Binary Input",
            "Binary packet input",
            false)]
        public byte[] BinaryInput
        {
            get => binaryInput;
            set => binaryInput = value;
        }

        // ============================================================
        // TEXT OUTPUT
        // ============================================================

        private string originalText;
        private string modifiedText;

        [PropertyInfo(
            Direction.OutputData,
            "Original Text",
            "Original text packet",
            false)]
        public string OriginalText
        {
            get => originalText;
            set
            {
                originalText = value;
                OnPropertyChanged("OriginalText");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Modified Text",
            "Modified text packet",
            false)]
        public string ModifiedText
        {
            get => modifiedText;
            set
            {
                modifiedText = value;
                OnPropertyChanged("ModifiedText");
            }
        }

        // ============================================================
        // BINARY OUTPUT
        // ============================================================

        private byte[] originalBinary;
        private byte[] modifiedBinary;

        [PropertyInfo(
            Direction.OutputData,
            "Original Binary",
            "Original binary packet",
            false)]
        public byte[] OriginalBinary
        {
            get => originalBinary;
            set
            {
                originalBinary = value;
                OnPropertyChanged("OriginalBinary");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Modified Binary",
            "Modified binary packet",
            false)]
        public byte[] ModifiedBinary
        {
            get => modifiedBinary;
            set
            {
                modifiedBinary = value;
                OnPropertyChanged("ModifiedBinary");
            }
        }

        // ============================================================
        // HEX DISPLAY
        // ============================================================

        private string originalHex;
        private string modifiedHex;

        [PropertyInfo(
            Direction.OutputData,
            "Original Hex",
            "Original packet in hex",
            false)]
        public string OriginalHex
        {
            get => originalHex;
            set
            {
                originalHex = value;
                OnPropertyChanged("OriginalHex");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Modified Hex",
            "Modified packet in hex",
            false)]
        public string ModifiedHex
        {
            get => modifiedHex;
            set
            {
                modifiedHex = value;
                OnPropertyChanged("ModifiedHex");
            }
        }

        // ============================================================
        // METADATA
        // ============================================================

        private string attackLog;
        private string changedBytes;
        private string attackMetadata;
        private bool attackDetected;

        [PropertyInfo(
            Direction.OutputData,
            "Attack Log",
            "Attack execution log",
            false)]
        public string AttackLog
        {
            get => attackLog;
            set
            {
                attackLog = value;
                OnPropertyChanged("AttackLog");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Changed Bytes",
            "Changed byte positions",
            false)]
        public string ChangedBytes
        {
            get => changedBytes;
            set
            {
                changedBytes = value;
                OnPropertyChanged("ChangedBytes");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Attack Metadata",
            "Attack metadata",
            false)]
        public string AttackMetadata
        {
            get => attackMetadata;
            set
            {
                attackMetadata = value;
                OnPropertyChanged("AttackMetadata");
            }
        }

        [PropertyInfo(
            Direction.OutputData,
            "Attack Detected",
            "Whether attack executed",
            false)]
        public bool AttackDetected
        {
            get => attackDetected;
            set
            {
                attackDetected = value;
                OnPropertyChanged("AttackDetected");
            }
        }

        // ============================================================
        // EXECUTE
        // ============================================================

        public void Execute()
        {
            ProgressChanged(0, 100);

            try
            {
                AttackDetected = false;

                ChangedBytes = "None";

                AttackLog = "";

                AttackMetadata = "";

                // ====================================================
                // TEXT MODE
                // ====================================================

                if (settings.Mode ==
                    AttackSimulatorSettings.DataMode.TextMode)
                {
                    ExecuteTextMode();
                }

                // ====================================================
                // BINARY MODE
                // ====================================================

                else
                {
                    ExecuteBinaryMode();
                }

                ProgressChanged(100, 100);
            }
            catch (Exception ex)
            {
                AttackLog = "Execution Error";

                GuiLogMessage(
                    ex.Message,
                    NotificationLevel.Error);
            }
        }

        // ============================================================
        // TEXT MODE
        // ============================================================

        private void ExecuteTextMode()
        {
            if (string.IsNullOrWhiteSpace(TextInput))
            {
                AttackLog = "No Text Input";

                return;
            }

            OriginalText = TextInput;

            ModifiedText = TextInput;

            PacketHistory.Add(TextInput);

            switch (settings.SelectedAttack)
            {
                case AttackSimulatorSettings.AttackMode.None:

                    AttackLog =
                        "No attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.ReplayAttack:

                    ModifiedText = TextInput;

                    AttackDetected = true;

                    AttackLog =
                        "Replay attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.TamperingAttack:

                    ModifiedText =
                        TextInput + "_TAMPERED";

                    AttackDetected = true;

                    ChangedBytes =
                        GetChangedBytes(
                            OriginalText,
                            ModifiedText);

                    AttackLog =
                        "Tampering attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.DelayAttack:

                    Thread.Sleep(
                        settings.DelayMilliseconds);

                    ModifiedText = TextInput;

                    AttackDetected = true;

                    AttackLog =
                        "Delay attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.PacketDrop:

                    ModifiedText = "";

                    AttackDetected = true;

                    AttackLog =
                        "Packet dropped.";

                    break;

                case AttackSimulatorSettings.AttackMode.MITMAttack:

                    ModifiedText =
                        "[MITM]" + TextInput;

                    AttackDetected = true;

                    ChangedBytes =
                        GetChangedBytes(
                            OriginalText,
                            ModifiedText);

                    AttackLog =
                        "MITM attack executed.";

                    break;
            }
        }

        // ============================================================
        // BINARY MODE
        // ============================================================

        private void ExecuteBinaryMode()
        {
            if (BinaryInput == null ||
                BinaryInput.Length == 0)
            {
                AttackLog = "No Binary Input";

                return;
            }

            OriginalBinary =
                BinaryInput.ToArray();

            ModifiedBinary =
                BinaryInput.ToArray();

            OriginalHex =
                BytesToHex(OriginalBinary);

            ModifiedHex =
                BytesToHex(ModifiedBinary);

            switch (settings.SelectedAttack)
            {
                case AttackSimulatorSettings.AttackMode.None:

                    AttackLog =
                        "No attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.ReplayAttack:

                    ModifiedBinary =
                        BinaryInput.ToArray();

                    AttackDetected = true;

                    AttackLog =
                        "Replay attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.BitFlipAttack:

                    ModifiedBinary =
                        PerformBitFlip(
                            BinaryInput);

                    ModifiedHex =
                        BytesToHex(ModifiedBinary);

                    ChangedBytes =
                        GetChangedBytesBinary(
                            OriginalBinary,
                            ModifiedBinary);

                    AttackDetected = true;

                    AttackLog =
                        "Bit flip attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.TamperingAttack:

                    ModifiedBinary =
                        PerformBinaryTamper(
                            BinaryInput);

                    ModifiedHex =
                        BytesToHex(ModifiedBinary);

                    ChangedBytes =
                        GetChangedBytesBinary(
                            OriginalBinary,
                            ModifiedBinary);

                    AttackDetected = true;

                    AttackLog =
                        "Binary tampering executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.DelayAttack:

                    Thread.Sleep(
                        settings.DelayMilliseconds);

                    ModifiedBinary =
                        BinaryInput.ToArray();

                    AttackDetected = true;

                    AttackLog =
                        "Delay attack executed.";

                    break;

                case AttackSimulatorSettings.AttackMode.PacketDrop:

                    ModifiedBinary =
                        new byte[0];

                    ModifiedHex = "";

                    AttackDetected = true;

                    AttackLog =
                        "Packet dropped.";

                    break;

                case AttackSimulatorSettings.AttackMode.MITMAttack:

                    ModifiedBinary =
                        PerformMITM(BinaryInput);

                    ModifiedHex =
                        BytesToHex(ModifiedBinary);

                    ChangedBytes =
                        GetChangedBytesBinary(
                            OriginalBinary,
                            ModifiedBinary);

                    AttackDetected = true;

                    AttackLog =
                        "MITM attack executed.";

                    break;
            }

            AttackMetadata =
                $"Mode: Binary\n" +
                $"Attack: {settings.SelectedAttack}\n" +
                $"Packet Size: {BinaryInput.Length} bytes";
        }

        // ============================================================
        // BIT FLIP
        // ============================================================

        private byte[] PerformBitFlip(byte[] input)
        {
            byte[] output =
                input.ToArray();

            if (output.Length > 0)
            {
                output[0] ^= 0x01;
            }

            return output;
        }

        // ============================================================
        // BINARY TAMPER
        // ============================================================

        private byte[] PerformBinaryTamper(
            byte[] input)
        {
            byte[] output =
                input.ToArray();

            if (output.Length > 5)
            {
                output[5] ^= 0xFF;
            }

            return output;
        }

        // ============================================================
        // MITM
        // ============================================================

        private byte[] PerformMITM(byte[] input)
        {
            byte[] output =
                input.ToArray();

            if (output.Length > 10)
            {
                output[10] ^= 0xAA;
            }

            return output;
        }

        // ============================================================
        // HEX
        // ============================================================

        private string BytesToHex(byte[] data)
        {
            return BitConverter
                .ToString(data)
                .Replace("-", " ");
        }

        // ============================================================
        // TEXT DIFFERENCE
        // ============================================================

        private string GetChangedBytes(
            string original,
            string modified)
        {
            StringBuilder builder =
                new StringBuilder();

            int length =
                Math.Min(
                    original.Length,
                    modified.Length);

            for (int i = 0; i < length; i++)
            {
                if (original[i] != modified[i])
                {
                    builder.Append(i);
                    builder.Append(" ");
                }
            }

            return builder.Length == 0
                ? "None"
                : builder.ToString();
        }

        // ============================================================
        // BINARY DIFFERENCE
        // ============================================================

        private string GetChangedBytesBinary(
            byte[] original,
            byte[] modified)
        {
            StringBuilder builder =
                new StringBuilder();

            int length =
                Math.Min(
                    original.Length,
                    modified.Length);

            for (int i = 0; i < length; i++)
            {
                if (original[i] != modified[i])
                {
                    builder.Append(i);
                    builder.Append(" ");
                }
            }

            return builder.Length == 0
                ? "None"
                : builder.ToString();
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event StatusChangedEventHandler
            OnPluginStatusChanged;

        public event GuiLogNotificationEventHandler
            OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler
            OnPluginProgressChanged;

        public event PropertyChangedEventHandler
            PropertyChanged;

        // ============================================================
        // GUI LOG
        // ============================================================

        private void GuiLogMessage(
            string message,
            NotificationLevel level)
        {
            EventsHelper.GuiLogMessage(
                OnGuiLogNotificationOccured,
                this,
                new GuiLogEventArgs(
                    message,
                    this,
                    level));
        }

        // ============================================================
        // PROGRESS
        // ============================================================

        private void ProgressChanged(
            double value,
            double max)
        {
            EventsHelper.ProgressChanged(
                OnPluginProgressChanged,
                this,
                new PluginProgressEventArgs(
                    value,
                    max));
        }

        // ============================================================
        // PROPERTY CHANGED
        // ============================================================

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        // ============================================================
        // REQUIRED
        // ============================================================

        public UserControl Presentation => null;

        public void Initialize()
        {

        }

        public void Dispose()
        {

        }

        public void Stop()
        {

        }

        public void PreExecution()
        {

        }

        public void PostExecution()
        {

        }
    }
}