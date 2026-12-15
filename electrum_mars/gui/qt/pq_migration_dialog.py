# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file LICENCE or http://www.opensource.org/licenses/mit-license.php.
"""One-click 'Migrate to Quantum-Safe (PQ)' dialog for Electrum-Mars Qt GUI (WO-028)."""

from typing import Optional

from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from electrum_mars import pq, pq_migration
from electrum_mars.i18n import _
from electrum_mars.util import UserFacingException


class QuantumMigrationDialog(QDialog):
    """Guides users through sweeping legacy ECDSA UTXOs into native P2WPQH (mars1z...) outputs."""

    def __init__(self, main_window):
        super().__init__(main_window)
        self.main_window = main_window
        self.wallet = main_window.wallet
        self._last_plan: Optional[pq_migration.MigrationPlan] = None

        self.setWindowTitle(_("Migrate to Quantum-Safe (P2WPQH / mars1z...)"))
        self.setMinimumWidth(680)

        layout = QVBoxLayout(self)

        self.phase_label = QLabel()
        self.phase_label.setWordWrap(True)
        layout.addWidget(self.phase_label)

        summary_form = QFormLayout()
        self.exposed_lbl = QLabel()
        self.hashed_lbl = QLabel()
        self.pq_lbl = QLabel()
        summary_form.addRow(_("Exposed legacy UTXOs (reused / P2PK):"), self.exposed_lbl)
        summary_form.addRow(_("Hashed legacy UTXOs (fresh P2PKH/P2WPKH):"), self.hashed_lbl)
        summary_form.addRow(_("Quantum-safe P2WPQH (mars1z...):"), self.pq_lbl)
        layout.addLayout(summary_form)

        opts_row = QHBoxLayout()
        opts_row.addWidget(QLabel(_("Mode:")))
        self.mode_combo = QComboBox()
        self.mode_combo.addItem(_("Exposed addresses first (Recommended)"), "exposed_first")
        self.mode_combo.addItem(_("All legacy UTXOs"), "all")
        self.mode_combo.addItem(_("Hashed legacy only"), "hashed_only")
        self.mode_combo.currentIndexChanged.connect(self.refresh_preview)
        opts_row.addWidget(self.mode_combo)

        self.custom_fee_cb = QCheckBox(_("Custom fee (sat/vB):"))
        self.custom_fee_cb.toggled.connect(self._on_fee_toggle)
        opts_row.addWidget(self.custom_fee_cb)

        self.fee_spin = QDoubleSpinBox()
        self.fee_spin.setDecimals(2)
        self.fee_spin.setRange(1.0, float(pq_migration.MAX_MIGRATION_FEE_RATE_SAT_VB))
        self.fee_spin.setEnabled(False)
        self.fee_spin.valueChanged.connect(self.refresh_preview)
        opts_row.addWidget(self.fee_spin)
        layout.addLayout(opts_row)

        self.preview_table = QTableWidget(0, 5)
        self.preview_table.setHorizontalHeaderLabels([
            _("Batch"), _("Class"), _("Inputs"), _("Est. Weight (WU)"), _("Est. Fee"),
        ])
        self.preview_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.preview_table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.preview_table)

        self.summary_label = QLabel()
        self.summary_label.setWordWrap(True)
        layout.addWidget(self.summary_label)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton(_("Refresh"))
        self.refresh_btn.clicked.connect(self.refresh_preview)
        self.new_pq_addr_btn = QPushButton(_("New PQ Receive Address"))
        self.new_pq_addr_btn.clicked.connect(self._create_new_pq_address)
        self.migrate_btn = QPushButton(_("Migrate to Quantum-Safe"))
        self.migrate_btn.clicked.connect(self._execute_migration)
        close_btn = QPushButton(_("Close"))
        close_btn.clicked.connect(self.reject)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addWidget(self.new_pq_addr_btn)
        btn_row.addStretch(1)
        btn_row.addWidget(self.migrate_btn)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        self.refresh_preview()

    def _fmt_mars(self, sats: int) -> str:
        return self.main_window.format_amount_and_units(sats)

    def _on_fee_toggle(self, checked: bool) -> None:
        self.fee_spin.setEnabled(checked)
        self.refresh_preview()

    def _selected_feerate(self) -> Optional[float]:
        return float(self.fee_spin.value()) if self.custom_fee_cb.isChecked() else None

    def refresh_preview(self) -> None:
        status = pq_migration.get_quantum_migration_status(self.wallet)
        self.exposed_lbl.setText(
            f"{self._fmt_mars(status['legacy_exposed_balance_sats'])} ({status['legacy_exposed_utxo_count']} UTXOs)"
        )
        self.hashed_lbl.setText(
            f"{self._fmt_mars(status['legacy_hashed_balance_sats'])} ({status['legacy_hashed_utxo_count']} UTXOs)"
        )
        self.pq_lbl.setText(
            f"{self._fmt_mars(status['pq_balance_sats'])} ({status['pq_utxo_count']} UTXOs)"
        )

        min_rate = max(1.0, float(status["min_fee_rate_sat_vb"]))
        self.fee_spin.blockSignals(True)
        self.fee_spin.setMinimum(min_rate)
        if not self.custom_fee_cb.isChecked() or self.fee_spin.value() < min_rate:
            self.fee_spin.setValue(min_rate)
        self.fee_spin.blockSignals(False)

        self.preview_table.setRowCount(0)
        self._last_plan = None

        if not status["migration_enabled"]:
            h_pq = status.get("pq_activation_height") or 0
            rem = status.get("blocks_until_pq_activation")
            cur = status.get("current_height") or 0
            if h_pq > 0 and rem is not None:
                self.phase_label.setText(
                    _("<b>Waiting for H_pq activation (block {h:,}):</b> Currently at block {cur:,} "
                      "({rem:,} block(s) remaining including safety margin). Post-quantum (mars1z...) "
                      "addresses unlock automatically once activated.").format(h=h_pq, cur=cur, rem=rem)
                )
            else:
                self.phase_label.setText(
                    _("<b>Waiting for H_pq activation:</b> Post-quantum (mars1z...) addresses are disabled until witness v2 activates on this chain.")
                )
            self.summary_label.setText("")
            self.new_pq_addr_btn.setEnabled(False)
            self.migrate_btn.setEnabled(False)
            return

        if not status["slhdsa_available"]:
            self.phase_label.setText(
                _("<b>SLH-DSA library missing:</b> Build libslhdsa with contrib/make_libslhdsa.sh to enable PQ migration.")
            )
            self.summary_label.setText("")
            self.new_pq_addr_btn.setEnabled(False)
            self.migrate_btn.setEnabled(False)
            return

        self.new_pq_addr_btn.setEnabled(True)

        if status["phase"] == "migrated":
            self.phase_label.setText(
                _("<b>All spendable funds are already quantum-safe (P2WPQH / mars1z...).</b>")
            )
            self.summary_label.setText("")
            self.migrate_btn.setEnabled(False)
            return

        self.phase_label.setText(
            _("<b>Ready to migrate:</b> Sweeps legacy UTXOs into fresh native P2WPQH (mars1z...) addresses "
              "in batches &lt;= 400,000 WU (SLH-DSA-SHA2-128s).")
        )
        try:
            plan = pq_migration.plan_and_execute_pq_migration(
                self.wallet,
                mode=self.mode_combo.currentData(),
                dry_run=True,
                feerate_sat_vb=self._selected_feerate(),
                max_tx_weight=pq.MAX_STANDARD_TX_WEIGHT,
            )
        except Exception as e:
            self.summary_label.setText(f"<span style='color:#c0392b'>{e}</span>")
            self.migrate_btn.setEnabled(False)
            return

        self._last_plan = plan
        self.preview_table.setRowCount(len(plan.batches))
        for row, b in enumerate(plan.batches):
            self.preview_table.setItem(row, 0, QTableWidgetItem(f"#{b.index + 1}"))
            self.preview_table.setItem(row, 1, QTableWidgetItem(b.exposure_class))
            self.preview_table.setItem(row, 2, QTableWidgetItem(str(len(b.inputs))))
            self.preview_table.setItem(row, 3, QTableWidgetItem(f"{b.estimated_weight:,}"))
            self.preview_table.setItem(row, 4, QTableWidgetItem(self._fmt_mars(b.estimated_fee_sats)))

        self.summary_label.setText(
            _("Plan: {txs} transaction(s), {ins} input(s), total {val}, est. fee {fee} ({rate:.2f} sat/vB), skipped dust: {dust}.").format(
                txs=len(plan.batches),
                ins=plan.total_inputs,
                val=self._fmt_mars(plan.total_input_value_sats),
                fee=self._fmt_mars(plan.total_fee_sats),
                rate=plan.feerate_sat_vb,
                dust=plan.skipped_dust_inputs,
            )
        )
        self.migrate_btn.setEnabled(len(plan.batches) > 0)

    def _create_new_pq_address(self) -> None:
        password = None
        if self.wallet.has_password():
            password = self.main_window.password_dialog(
                _("Enter your wallet password to derive a fresh P2WPQH (mars1z...) receive address:")
            )
            if password is None:
                return
        try:
            info = pq_migration.get_new_pq_address(self.wallet, password=password, for_change=False)
        except Exception as e:
            QMessageBox.warning(self, _("PQ Address Error"), str(e))
            return
        addr = str(info["address"])
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(addr)
        QMessageBox.information(
            self,
            _("New Quantum-Safe Address"),
            _("Derived fresh P2WPQH receive address (copied to clipboard):\n\n{addr}\n\nPath: {path}").format(
                addr=addr,
                path=info["path"],
            ),
        )
        self.refresh_preview()

    def _execute_migration(self) -> None:
        if not self._last_plan or not self._last_plan.batches:
            return
        password = None
        if self.wallet.has_password():
            password = self.main_window.password_dialog(
                _("Enter your wallet password to derive fresh P2WPQH (mars1z...) addresses and sign migration batches:")
            )
            if password is None:
                return

        reply = QMessageBox.question(
            self,
            _("Confirm Quantum-Safe Migration"),
            _("Sign and broadcast {txs} migration transaction(s) moving {val} (est. fee {fee}) to fresh P2WPQH addresses?").format(
                txs=len(self._last_plan.batches),
                val=self._fmt_mars(self._last_plan.total_input_value_sats),
                fee=self._fmt_mars(self._last_plan.total_fee_sats),
            ),
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        self.progress.setVisible(True)
        self.progress.setRange(0, len(self._last_plan.batches))
        self.progress.setValue(0)
        self.migrate_btn.setEnabled(False)

        def on_progress(done: int, total: int) -> None:
            self.progress.setRange(0, max(1, total))
            self.progress.setValue(done)

        try:
            plan = pq_migration.plan_and_execute_pq_migration(
                self.wallet,
                password=password,
                mode=self.mode_combo.currentData(),
                dry_run=False,
                feerate_sat_vb=self._selected_feerate(),
                max_tx_weight=pq.MAX_STANDARD_TX_WEIGHT,
                on_progress=on_progress,
            )
            broadcast_txids = []
            for batch in plan.batches:
                if batch.tx is None:
                    continue
                if self.main_window.network:
                    self.main_window.network.run_from_another_thread(
                        self.main_window.network.broadcast_transaction(batch.tx)
                    )
                broadcast_txids.append(batch.tx.txid())
        except UserFacingException as e:
            QMessageBox.warning(self, _("Migration Error"), str(e))
            self.refresh_preview()
            return
        except Exception as e:
            QMessageBox.critical(self, _("Migration Failed"), str(e))
            self.refresh_preview()
            return
        finally:
            self.progress.setVisible(False)

        QMessageBox.information(
            self,
            _("Migration Complete"),
            _("Successfully migrated {n} batch(es) to quantum-safe P2WPQH addresses:\n{txids}").format(
                n=len(broadcast_txids),
                txids="\n".join(broadcast_txids),
            ),
        )
        self.refresh_preview()
