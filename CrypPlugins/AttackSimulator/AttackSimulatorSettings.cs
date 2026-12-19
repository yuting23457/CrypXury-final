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
using System.ComponentModel;

namespace CrypTool.Plugins.AttackSimulator
{
    public class AttackSimulatorSettings : ISettings
    {
        // ============================================================
        // VARIABLES
        // ============================================================

        private DataMode mode =
            DataMode.TextMode;

        private AttackMode selectedAttack =
            AttackMode.None;

        private int delayMilliseconds =
            3000;

        private bool enableLogging =
            true;

        private bool enablePacketHistory =
            true;

        // ============================================================
        // DATA MODE
        // ============================================================

        [TaskPane(
            "Data Mode",
            "Select text or binary mode",
            null,
            0,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "Text Mode",
                "Binary Mode"
            })]
        public DataMode Mode
        {
            get => mode;
            set
            {
                mode = value;
                OnPropertyChanged("Mode");
            }
        }

        // ============================================================
        // ATTACK MODE
        // ============================================================

        [TaskPane(
            "Attack Mode",
            "Select attack simulation mode",
            null,
            1,
            false,
            ControlType.ComboBox,
            new string[]
            {
                "None",
                "Replay Attack",
                "Bit Flip Attack",
                "Tampering Attack",
                "Packet Drop",
                "Delay Attack",
                "MITM Attack"
            })]
        public AttackMode SelectedAttack
        {
            get => selectedAttack;
            set
            {
                selectedAttack = value;
                OnPropertyChanged("SelectedAttack");
            }
        }

        // ============================================================
        // DELAY
        // ============================================================

        [TaskPane(
            "Delay Milliseconds",
            "Delay time for delay attack",
            null,
            2,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            0,
            60000)]
        public int DelayMilliseconds
        {
            get => delayMilliseconds;
            set
            {
                delayMilliseconds = value;
                OnPropertyChanged("DelayMilliseconds");
            }
        }

        // ============================================================
        // ENABLE LOGGING
        // ============================================================

        [TaskPane(
            "Enable Logging",
            "Enable attack logging",
            null,
            3,
            false,
            ControlType.CheckBox)]
        public bool EnableLogging
        {
            get => enableLogging;
            set
            {
                enableLogging = value;
                OnPropertyChanged("EnableLogging");
            }
        }

        // ============================================================
        // PACKET HISTORY
        // ============================================================

        [TaskPane(
            "Enable Packet History",
            "Store packet history",
            null,
            4,
            false,
            ControlType.CheckBox)]
        public bool EnablePacketHistory
        {
            get => enablePacketHistory;
            set
            {
                enablePacketHistory = value;
                OnPropertyChanged("EnablePacketHistory");
            }
        }

        // ============================================================
        // ENUMS
        // ============================================================

        public enum DataMode
        {
            TextMode,

            BinaryMode
        }

        public enum AttackMode
        {
            None,

            ReplayAttack,

            BitFlipAttack,

            TamperingAttack,

            PacketDrop,

            DelayAttack,

            MITMAttack
        }

        // ============================================================
        // EVENTS
        // ============================================================

        public event PropertyChangedEventHandler
            PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(
                this,
                new PropertyChangedEventArgs(name));
        }

        // ============================================================
        // REQUIRED
        // ============================================================

        public void Initialize()
        {

        }
    }
}