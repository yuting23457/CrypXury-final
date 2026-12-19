using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.AttackerSimulation
{
    public class AttackerSimulationSettings : ISettings
    {
        private AttackMode _selectedAttack = AttackMode.Tamper;
        private int _attackPower = 50;

        [TaskPane("Attack Type", "Select the type of attack to perform", null, 0, false,
            ControlType.ComboBox, new string[] { "Tamper", "Replay", "QuantumSimulated" })]
        public AttackMode SelectedAttack
        {
            get => _selectedAttack;
            set
            {
                if (_selectedAttack != value)
                {
                    _selectedAttack = value;
                    OnPropertyChanged("SelectedAttack");
                }
            }
        }

        [TaskPane("Attack Power", "Strength of the simulated quantum attacker (0–100)", null, 1, false,
            ControlType.Slider, 0, 100)]
        public int AttackPower
        {
            get => _attackPower;
            set
            {
                if (_attackPower != value)
                {
                    _attackPower = value;
                    OnPropertyChanged("AttackPower");
                }
            }
        }
        public void Initialize()
        {

        }
        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
    }
}
