use cipher_core::{
    BytesFormat, CipherError,
    asymmetric::{
        MAX_PQC_CONTEXT_LEN, ed25519_generate_keypair, ed25519_sign, ed25519_verify,
        ml_dsa_generate_keypair, ml_dsa_sign, ml_dsa_verify, ml_kem_decapsulate,
        ml_kem_encapsulate, ml_kem_generate_keypair, rsa_decrypt, rsa_encrypt,
        rsa_generate_keypair, rsa_sign, rsa_verify, slh_dsa_generate_keypair, slh_dsa_sign,
        slh_dsa_verify, sm2_decrypt, sm2_encrypt, sm2_generate_keypair, sm2_sign, sm2_verify,
    },
    decode_bytes, encode_bytes,
};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, Entity, SharedString, Task, Window,
    component::input::TextareaState,
};

use crate::{i18n, settings::current_locale, shared::TaskStatus};

use super::{
    state::{
        AlgoBuffers, AsymmetricAlgo, AsymmetricCryptoOp, AsymmetricError, AsymmetricKemOp,
        AsymmetricSignOp, AsymmetricTab, VerifyResult, reencode_in_place,
    },
    view::AsymmetricView,
};

fn set_text(
    entity: &Entity<TextareaState>,
    val: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) {
    let text = val.into();
    entity.update(cx, |state, cx| state.set_value(text, window, cx));
}

fn reencode_entity(
    entity: &Entity<TextareaState>,
    from: BytesFormat,
    to: BytesFormat,
    window: &mut Window,
    cx: &mut App,
) {
    if let Some(updated) = reencode_in_place(entity.read(cx).value().as_ref(), from, to) {
        set_text(entity, updated, window, cx);
    }
}

impl AsymmetricView {
    pub fn execute_primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_tab() {
            AsymmetricTab::Keys => self.generate_keypair(window, cx),
            AsymmetricTab::Crypto => match self.active_buffers().crypto_op {
                AsymmetricCryptoOp::Encrypt => self.encrypt(window, cx),
                AsymmetricCryptoOp::Decrypt => self.decrypt(window, cx),
            },
            AsymmetricTab::Sign => match self.active_buffers().sign_op {
                AsymmetricSignOp::Sign => self.sign(window, cx),
                AsymmetricSignOp::Verify => self.verify(window, cx),
            },
            AsymmetricTab::Kem => match self.active_buffers().kem_op {
                AsymmetricKemOp::Encapsulate => self.encapsulate(window, cx),
                AsymmetricKemOp::Decapsulate => self.decapsulate(window, cx),
            },
        }
    }

    pub fn swap_io(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_tab() != AsymmetricTab::Crypto {
            return;
        }
        let common = self.active_buffers_mut();
        let output = common.crypto_out.read(cx).value();
        let (in_e, out_e) = (common.crypto_in.clone(), common.crypto_out.clone());
        common.clear_error();
        set_text(&in_e, output, window, cx);
        set_text(&out_e, "", window, cx);
        cx.notify();
    }

    pub fn copy_output(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let common = self.active_buffers();
        let value = match self.active_tab() {
            AsymmetricTab::Keys => common.pub_key.read(cx).value(),
            AsymmetricTab::Crypto => common.crypto_out.read(cx).value(),
            AsymmetricTab::Sign => common.sig_out.read(cx).value(),
            AsymmetricTab::Kem => common.kem_ss.read(cx).value(),
        };
        if !value.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
        }
    }

    pub fn clear_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tab = self.active_tab();
        let common = self.active_buffers_mut();
        common.invalidate_op();
        common.clear_error();
        let (left, right) = match tab {
            AsymmetricTab::Keys => (common.pub_key.clone(), common.priv_key.clone()),
            AsymmetricTab::Crypto => (common.crypto_in.clone(), common.crypto_out.clone()),
            AsymmetricTab::Sign => {
                common.verify_result = None;
                (common.sign_msg.clone(), common.sig_out.clone())
            }
            AsymmetricTab::Kem => (common.kem_ct.clone(), common.kem_ss.clone()),
        };
        set_text(&left, "", window, cx);
        set_text(&right, "", window, cx);
        cx.notify();
    }

    pub fn status_text(&self, cx: &App) -> (String, String) {
        let locale = current_locale(cx);
        let s = i18n::strings(locale);
        let tab = self.active_tab();
        let left = i18n::status_asymmetric(
            locale,
            self.active_algo_display_name(),
            tab.display_name(locale),
        );
        let common = self.active_buffers();
        let right = if common.error.is_some() || common.has_failed_status() {
            s.common.error
        } else if tab == AsymmetricTab::Sign
            && let Some(result) = common.verify_result
        {
            match result {
                VerifyResult::Passed => s.asymmetric.verify_passed,
                VerifyResult::Failed => s.asymmetric.verify_failed,
            }
        } else if common.keygen_status == TaskStatus::Running {
            s.common.generating
        } else if common.op_status == TaskStatus::Running {
            s.common.computing
        } else {
            s.common.ready
        };
        (left, right.to_string())
    }

    pub(super) fn on_cipher_format_change(
        &mut self,
        algo: AsymmetricAlgo,
        next: BytesFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let common = self.buffers_mut_for(algo);
        let prev = std::mem::replace(&mut common.cipher_format, next);
        common.clear_error();
        let target = if common.crypto_op == AsymmetricCryptoOp::Encrypt {
            common.crypto_out.clone()
        } else {
            common.crypto_in.clone()
        };
        reencode_entity(&target, prev, next, window, cx);
        cx.notify();
    }

    pub(super) fn on_sig_format_change(
        &mut self,
        algo: AsymmetricAlgo,
        next: BytesFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let common = self.buffers_mut_for(algo);
        let prev = std::mem::replace(&mut common.sig_format, next);
        common.verify_result = None;
        common.clear_error();
        let target = common.sig_out.clone();
        reencode_entity(&target, prev, next, window, cx);
        cx.notify();
    }

    pub(super) fn on_kem_format_change(
        &mut self,
        algo: AsymmetricAlgo,
        next: BytesFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let common = self.buffers_mut_for(algo);
        let prev = std::mem::replace(&mut common.kem_format, next);
        common.clear_error();
        let (ct, ss) = (common.kem_ct.clone(), common.kem_ss.clone());
        reencode_entity(&ct, prev, next, window, cx);
        reencode_entity(&ss, prev, next, window, cx);
        cx.notify();
    }

    pub(super) fn generate_keypair(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        if self.buffers_for(algo).keygen_status == TaskStatus::Running {
            return;
        }
        let rev = self.buffers_mut_for(algo).begin_keygen();
        cx.notify();

        let task = match algo {
            AsymmetricAlgo::Sm2 => {
                let fmt = self.sm2.key_format;
                cx.background_spawn(async move { sm2_generate_keypair(fmt) })
            }
            AsymmetricAlgo::Rsa => {
                let (bits, fmt) = (self.rsa.key_bits, self.rsa.key_format);
                cx.background_spawn(async move { rsa_generate_keypair(bits, fmt) })
            }
            AsymmetricAlgo::Ed25519 => {
                let fmt = self.ed25519.key_format;
                cx.background_spawn(async move { ed25519_generate_keypair(fmt) })
            }
            AsymmetricAlgo::MlKem => {
                let (p, fmt) = (self.ml_kem.param, self.ml_kem.key_format);
                cx.background_spawn(async move { ml_kem_generate_keypair(p, fmt) })
            }
            AsymmetricAlgo::MlDsa => {
                let (p, fmt) = (self.ml_dsa.param, self.ml_dsa.key_format);
                cx.background_spawn(async move { ml_dsa_generate_keypair(p, fmt) })
            }
            AsymmetricAlgo::SlhDsa => {
                let (p, fmt) = (self.slh_dsa.param, self.slh_dsa.key_format);
                cx.background_spawn(async move { slh_dsa_generate_keypair(p, fmt) })
            }
        };

        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let locale = current_locale(cx);
                let common = this.buffers_mut_for(algo);
                if common.keygen_revision != rev {
                    return;
                }
                match result
                    .and_then(|kp| Ok((kp.public_key.clone(), kp.private_key_utf8()?.to_string())))
                {
                    Ok((pk, sk)) => {
                        let (pk_e, sk_e) = (common.pub_key.clone(), common.priv_key.clone());
                        common.keygen_status = TaskStatus::Idle;
                        common.clear_error();
                        set_text(&pk_e, pk, window, cx);
                        set_text(&sk_e, sk, window, cx);
                    }
                    Err(err) => common.fail_keygen(&err, locale),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn encrypt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(pub_key) = self.require_key(false, cx) else {
            return;
        };
        let algo = self.active_algo;
        let pt = self.active_buffers().crypto_in.read(cx).value().to_string();
        let fmt = self.active_buffers().cipher_format;
        let result = match algo {
            AsymmetricAlgo::Sm2 => sm2_encrypt(&pub_key, pt.as_bytes(), self.sm2.cipher_order),
            AsymmetricAlgo::Rsa => rsa_encrypt(&pub_key, pt.as_bytes(), self.rsa.padding),
            _ => return,
        };
        let common = self.active_buffers_mut();
        match result {
            Ok(bytes) => {
                let out_e = common.crypto_out.clone();
                common.clear_error();
                set_text(&out_e, encode_bytes(&bytes, fmt), window, cx);
            }
            Err(err) => common.error = Some(AsymmetricError::from_cipher_error(&err)),
        }
        cx.notify();
    }

    fn decrypt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(priv_key) = self.require_key(true, cx) else {
            return;
        };
        let algo = self.active_algo;
        let ct_text = self.active_buffers().crypto_in.read(cx).value().to_string();
        let Some(ct) =
            self.decode_or_error(&ct_text, self.active_buffers().cipher_format, false, cx)
        else {
            return;
        };
        let result = match algo {
            AsymmetricAlgo::Sm2 => sm2_decrypt(&priv_key, &ct, self.sm2.cipher_order),
            AsymmetricAlgo::Rsa => rsa_decrypt(&priv_key, &ct, self.rsa.padding),
            _ => return,
        };
        let common = self.active_buffers_mut();
        match result {
            Ok(bytes) => {
                let out_e = common.crypto_out.clone();
                let text = String::from_utf8(bytes)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                common.clear_error();
                set_text(&out_e, text, window, cx);
            }
            Err(err) => common.error = Some(AsymmetricError::from_cipher_error(&err)),
        }
        cx.notify();
    }

    fn sign(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        if self.buffers_for(algo).op_status == TaskStatus::Running {
            return;
        }
        let Some(priv_key) = self.require_key(true, cx) else {
            return;
        };
        let msg = self.active_buffers().sign_msg.read(cx).value().to_string();
        match algo {
            AsymmetricAlgo::Sm2 | AsymmetricAlgo::Rsa => {
                let fmt = self.active_buffers().sig_format;
                let res = match algo {
                    AsymmetricAlgo::Sm2 => sm2_sign(
                        &priv_key,
                        &self.sm2.user_id_input.read(cx).value(),
                        msg.as_bytes(),
                    ),
                    _ => rsa_sign(&priv_key, msg.as_bytes(), self.rsa.sign_scheme),
                };
                let common = self.active_buffers_mut();
                common.verify_result = None;
                match res {
                    Ok(bytes) => {
                        let sig_e = common.sig_out.clone();
                        common.clear_error();
                        set_text(&sig_e, encode_bytes(&bytes, fmt), window, cx);
                    }
                    Err(err) => common.error = Some(AsymmetricError::from_cipher_error(&err)),
                }
                cx.notify();
            }
            AsymmetricAlgo::Ed25519 | AsymmetricAlgo::MlDsa | AsymmetricAlgo::SlhDsa => {
                let Some(ctx) = self.checked_pqc_context(cx) else {
                    return;
                };
                let rev = self.start_op(algo, true, cx);
                let (mp, sp) = (self.ml_dsa.param, self.slh_dsa.param);
                let task = cx.background_spawn(async move {
                    match algo {
                        AsymmetricAlgo::Ed25519 => ed25519_sign(&priv_key, msg.as_bytes()),
                        AsymmetricAlgo::MlDsa => ml_dsa_sign(mp, &priv_key, msg.as_bytes(), &ctx),
                        _ => slh_dsa_sign(sp, &priv_key, msg.as_bytes(), &ctx),
                    }
                });
                self.spawn_op(
                    algo,
                    rev,
                    task,
                    true,
                    window,
                    cx,
                    |common, bytes, win, cx| {
                        let (sig_e, fmt) = (common.sig_out.clone(), common.sig_format);
                        common.verify_result = None;
                        set_text(&sig_e, encode_bytes(&bytes, fmt), win, cx);
                    },
                );
            }
            AsymmetricAlgo::MlKem => {}
        }
    }

    fn verify(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let algo = self.active_algo;
        if self.buffers_for(algo).op_status == TaskStatus::Running {
            return;
        }
        let Some(pub_key) = self.require_key(false, cx) else {
            return;
        };
        let msg = self.active_buffers().sign_msg.read(cx).value().to_string();
        let sig_text = self.active_buffers().sig_out.read(cx).value().to_string();
        let Some(sig) = self.decode_or_error(&sig_text, self.active_buffers().sig_format, true, cx)
        else {
            return;
        };
        match algo {
            AsymmetricAlgo::Sm2 | AsymmetricAlgo::Rsa => {
                let res = match algo {
                    AsymmetricAlgo::Sm2 => sm2_verify(
                        &pub_key,
                        &self.sm2.user_id_input.read(cx).value(),
                        msg.as_bytes(),
                        &sig,
                    ),
                    _ => rsa_verify(&pub_key, msg.as_bytes(), &sig, self.rsa.sign_scheme),
                };
                let common = self.active_buffers_mut();
                match res {
                    Ok(ok) => {
                        common.verify_result = Some(if ok {
                            VerifyResult::Passed
                        } else {
                            VerifyResult::Failed
                        });
                        common.clear_error();
                    }
                    Err(err) => {
                        common.verify_result = None;
                        common.error = Some(AsymmetricError::from_cipher_error(&err));
                    }
                }
                cx.notify();
            }
            AsymmetricAlgo::Ed25519 | AsymmetricAlgo::MlDsa | AsymmetricAlgo::SlhDsa => {
                let Some(ctx) = self.checked_pqc_context(cx) else {
                    return;
                };
                let rev = self.start_op(algo, true, cx);
                let (mp, sp) = (self.ml_dsa.param, self.slh_dsa.param);
                let task = cx.background_spawn(async move {
                    match algo {
                        AsymmetricAlgo::Ed25519 => ed25519_verify(&pub_key, msg.as_bytes(), &sig),
                        AsymmetricAlgo::MlDsa => {
                            ml_dsa_verify(mp, &pub_key, msg.as_bytes(), &sig, &ctx)
                        }
                        _ => slh_dsa_verify(sp, &pub_key, msg.as_bytes(), &sig, &ctx),
                    }
                });
                self.spawn_op(algo, rev, task, true, window, cx, |common, ok, _, _| {
                    common.verify_result = Some(if ok {
                        VerifyResult::Passed
                    } else {
                        VerifyResult::Failed
                    });
                });
            }
            AsymmetricAlgo::MlKem => {}
        }
    }

    fn encapsulate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_algo != AsymmetricAlgo::MlKem
            || self.ml_kem.common.op_status == TaskStatus::Running
        {
            return;
        }
        let Some(pub_key) = self.require_key(false, cx) else {
            return;
        };
        let param = self.ml_kem.param;
        let rev = self.start_op(AsymmetricAlgo::MlKem, false, cx);
        let task = cx.background_spawn(async move { ml_kem_encapsulate(param, &pub_key) });
        self.spawn_op(
            AsymmetricAlgo::MlKem,
            rev,
            task,
            false,
            window,
            cx,
            |common, encap, win, cx| {
                let (ct_e, ss_e, fmt) = (
                    common.kem_ct.clone(),
                    common.kem_ss.clone(),
                    common.kem_format,
                );
                set_text(&ct_e, encode_bytes(&encap.ciphertext, fmt), win, cx);
                set_text(
                    &ss_e,
                    encode_bytes(encap.shared_secret.as_bytes(), fmt),
                    win,
                    cx,
                );
            },
        );
    }

    fn decapsulate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_algo != AsymmetricAlgo::MlKem
            || self.ml_kem.common.op_status == TaskStatus::Running
        {
            return;
        }
        let Some(priv_key) = self.require_key(true, cx) else {
            return;
        };
        let ct_text = self.ml_kem.common.kem_ct.read(cx).value().to_string();
        let Some(ct) = self.decode_or_error(&ct_text, self.ml_kem.common.kem_format, false, cx)
        else {
            return;
        };
        let param = self.ml_kem.param;
        let rev = self.start_op(AsymmetricAlgo::MlKem, false, cx);
        let task = cx.background_spawn(async move { ml_kem_decapsulate(param, &priv_key, &ct) });
        self.spawn_op(
            AsymmetricAlgo::MlKem,
            rev,
            task,
            false,
            window,
            cx,
            |common, ss, win, cx| {
                let (ss_e, fmt) = (common.kem_ss.clone(), common.kem_format);
                set_text(&ss_e, encode_bytes(ss.as_bytes(), fmt), win, cx);
            },
        );
    }

    fn start_op(
        &mut self,
        algo: AsymmetricAlgo,
        clear_verify: bool,
        cx: &mut Context<Self>,
    ) -> u64 {
        let common = self.buffers_mut_for(algo);
        let rev = common.begin_op();
        if clear_verify {
            common.verify_result = None;
        }
        cx.notify();
        rev
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_op<T: Send + 'static>(
        &self,
        algo: AsymmetricAlgo,
        rev: u64,
        task: Task<Result<T, CipherError>>,
        clear_verify_on_err: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
        on_ok: impl FnOnce(&mut AlgoBuffers, T, &mut Window, &mut App) + 'static,
    ) {
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let locale = current_locale(cx);
                let common = this.buffers_mut_for(algo);
                if common.op_revision != rev {
                    return;
                }
                match result {
                    Ok(value) => {
                        common.op_status = TaskStatus::Idle;
                        common.clear_error();
                        on_ok(common, value, window, cx);
                    }
                    Err(err) => {
                        if clear_verify_on_err {
                            common.verify_result = None;
                        }
                        common.fail_op(&err, locale);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn require_key(&mut self, private: bool, cx: &mut Context<Self>) -> Option<String> {
        let common = self.active_buffers();
        let entity = if private {
            &common.priv_key
        } else {
            &common.pub_key
        };
        let key = entity.read(cx).value().trim().to_string();
        if key.is_empty() {
            let tab = self.active_tab();
            let common = self.active_buffers_mut();
            if tab == AsymmetricTab::Sign {
                common.verify_result = None;
            }
            common.error = Some(if private {
                AsymmetricError::NeedPrivateKey
            } else {
                AsymmetricError::NeedPublicKey
            });
            cx.notify();
            return None;
        }
        Some(key)
    }

    fn decode_or_error(
        &mut self,
        text: &str,
        fmt: BytesFormat,
        clear_verify: bool,
        cx: &mut Context<Self>,
    ) -> Option<Vec<u8>> {
        match decode_bytes(text, fmt) {
            Ok(bytes) => Some(bytes),
            Err(err) => {
                let common = self.active_buffers_mut();
                if clear_verify {
                    common.verify_result = None;
                }
                common.error = Some(AsymmetricError::from_cipher_error(&err));
                cx.notify();
                None
            }
        }
    }

    fn checked_pqc_context(&mut self, cx: &mut Context<Self>) -> Option<Vec<u8>> {
        let context = match self.active_algo {
            AsymmetricAlgo::MlDsa => self
                .ml_dsa
                .context_input
                .read(cx)
                .value()
                .as_bytes()
                .to_vec(),
            AsymmetricAlgo::SlhDsa => self
                .slh_dsa
                .context_input
                .read(cx)
                .value()
                .as_bytes()
                .to_vec(),
            _ => Vec::new(),
        };
        if context.len() > MAX_PQC_CONTEXT_LEN {
            let common = self.active_buffers_mut();
            common.verify_result = None;
            common.error = Some(AsymmetricError::ContextTooLong);
            cx.notify();
            return None;
        }
        Some(context)
    }
}
