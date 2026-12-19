using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace CrypTool.Plugins.KerberosVisualizer
{
    public partial class KerberosVisualizerPresentation : UserControl
    {
        // ============================================================
        // CURRENT STEP
        // ============================================================

        private int currentStep = 1;
        private string step1Data;
        private string step2Data;
        private string step3Data;
        private string step4Data;
        private string step5Data;
        private string step6Data;

        // ============================================================
        // CONSTRUCTOR
        // ============================================================

        public KerberosVisualizerPresentation()
        {
            InitializeComponent();

            ShowCurrentStep();
        }

        public void SetActualData(int step, string data)
        {
            switch (step)
            {
                case 1:
                    step1Data = data;
                    break;

                case 2:
                    step2Data = data;
                    break;

                case 3:
                    step3Data = data;
                    break;

                case 4:
                    step4Data = data;
                    break;

                case 5:
                    step5Data = data;
                    break;

                case 6:
                    step6Data = data;
                    break;
            }

            if (currentStep == step)
            {
                ShowActualData();
            }
        }

        private void ShowActualData()
        {
            string data = "";

            switch (currentStep)
            {
                case 1:
                    data = step1Data;
                    break;

                case 2:
                    data = step2Data;
                    break;

                case 3:
                    data = step3Data;
                    break;

                case 4:
                    data = step4Data;
                    break;

                case 5:
                    data = step5Data;
                    break;

                case 6:
                    data = step6Data;
                    break;
            }

            if (string.IsNullOrEmpty(data))
            {
                ActualDataText.Text = "No execution data";
            }
            else
            {
                ActualDataText.Text = data;
            }
        }

        // ============================================================
        // UPDATE STEP
        // ============================================================

        public void UpdateStep(
            int step,
            string packet)
        {
            currentStep = step;

            ResetColors();

            PacketText.Text = packet;

            switch (step)
            {
                // ====================================================
                // STEP 1
                // ====================================================

                case 1:

                    Highlight(
                        ClientBox,
                        Brushes.DodgerBlue);

                    Highlight(
                        ASBox,
                        Brushes.OrangeRed);

                    StepText.Text =
                        "Step 1";

                    DescriptionText.Text =
                        "Client requests Ticket Granting Ticket";

                    break;

                // ====================================================
                // STEP 2
                // ====================================================

                case 2:

                    Highlight(
                        ASBox,
                        Brushes.OrangeRed);

                    Highlight(
                        ClientBox,
                        Brushes.DodgerBlue);

                    StepText.Text =
                        "Step 2";

                    DescriptionText.Text =
                        "AS returns Ticket Granting Ticket";

                    break;

                // ====================================================
                // STEP 3
                // ====================================================

                case 3:

                    Highlight(
                        ClientBox,
                        Brushes.DodgerBlue);

                    Highlight(
                        TGSBox,
                        Brushes.DarkOrange);

                    StepText.Text =
                        "Step 3";

                    DescriptionText.Text =
                        "Client requests Service Ticket";

                    break;

                // ====================================================
                // STEP 4
                // ====================================================

                case 4:

                    Highlight(
                        TGSBox,
                        Brushes.DarkOrange);

                    Highlight(
                        ClientBox,
                        Brushes.DodgerBlue);

                    StepText.Text =
                        "Step 4";

                    DescriptionText.Text =
                        "TGS returns Service Ticket";

                    break;

                // ====================================================
                // STEP 5
                // ====================================================

                case 5:

                    Highlight(
                        ClientBox,
                        Brushes.DodgerBlue);

                    Highlight(
                        ServerBox,
                        Brushes.LimeGreen);

                    StepText.Text =
                        "Step 5";

                    DescriptionText.Text =
                        "Client authenticates to Server";

                    break;

                // ====================================================
                // STEP 6
                // ====================================================

                case 6:

                    Highlight(
                        ServerBox,
                        Brushes.LimeGreen);

                    Highlight(
                        ClientBox,
                        Brushes.DodgerBlue);

                    StepText.Text =
                        "Step 6";

                    DescriptionText.Text =
                        "Mutual authentication completed";

                    break;
            }
        }

        // ============================================================
        // SHOW CURRENT STEP
        // ============================================================

        private void ShowCurrentStep()
        {
            switch (currentStep)
            {
                // ========================================================
                // STEP 1
                // ========================================================

                case 1:

                    UpdateStep(
                        1,
                        "C → AS : IDc || IDtgs || TS1");

                    break;

                // ========================================================
                // STEP 2
                // ========================================================

                case 2:

                    UpdateStep(
                        2,
                        "AS → C : E(Kc,[Kc,tgs || IDtgs || TS2 || Lifetime2 || Ticket_tgs])");

                    break;

                // ========================================================
                // STEP 3
                // ========================================================

                case 3:

                    UpdateStep(
                        3,
                        "C → TGS : IDv || Ticket_tgs || Authenticatorc");

                    break;

                // ========================================================
                // STEP 4
                // ========================================================

                case 4:

                    UpdateStep(
                        4,
                        "TGS → C : E(Kc,tgs,[Kc,v || IDv || TS4 || Lifetime4 || Ticketv])");

                    break;

                // ========================================================
                // STEP 5
                // ========================================================

                case 5:

                    UpdateStep(
                        5,
                        "C → V : Ticketv || Authenticatorc");

                    break;

                // ========================================================
                // STEP 6
                // ========================================================

                case 6:

                    UpdateStep(
                        6,
                        "V → C : E(Kc,v,[TS5 + 1])");

                    break;
            }
            ShowActualData();
        }

        // ============================================================
        // NEXT BUTTON
        // ============================================================

        private void NextButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            if (currentStep < 6)
            {
                currentStep++;
            }

            ShowCurrentStep();
        }

        // ============================================================
        // PREVIOUS BUTTON
        // ============================================================

        private void PrevButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            if (currentStep > 1)
            {
                currentStep--;
            }

            ShowCurrentStep();
        }

        // ============================================================
        // RESET COLORS
        // ============================================================

        private void ResetColors()
        {
            ClientBox.Background =
                Brushes.LightGray;

            ASBox.Background =
                Brushes.LightGray;

            TGSBox.Background =
                Brushes.LightGray;

            ServerBox.Background =
                Brushes.LightGray;

            ClientBox.Opacity = 0.5;
            ASBox.Opacity = 0.5;
            TGSBox.Opacity = 0.5;
            ServerBox.Opacity = 0.5;
        }

        // ============================================================
        // HIGHLIGHT
        // ============================================================

        private void Highlight(
            Border box,
            Brush color)
        {
            box.Background = color;

            box.Opacity = 1.0;

            DoubleAnimation glow =
                new DoubleAnimation();

            glow.From = 0.7;
            glow.To = 1.0;

            glow.Duration =
                TimeSpan.FromMilliseconds(700);

            glow.AutoReverse = true;

            glow.RepeatBehavior =
                RepeatBehavior.Forever;

            box.BeginAnimation(
                OpacityProperty,
                glow);
        }
    }
}