// #1444 negative control — M4-N-DIV-PAYLOAD-CREDENTIALS.
// One sign-in form with two mechanisms: a password submit and a one-time-code verify. Each handler
// is the same template (prevent default, raise its own busy flag, call Supabase auth, surface the
// error or navigate). What differs is the auth API called (signInWithPassword vs verifyOtp), the
// credentials object passed to it, and which busy flag the handler owns — the proposit
// login-form.tsx handlePasswordSubmit/handleVerifyOtp pair read as FALSE in #1444. Neither name is
// in the guard vocabulary, and the credentials name no query filter, tenant key or owner key.
import { useState, type FormEvent } from "react";
import { createClient } from "./supabase-shim";
import { useRouter } from "./router-shim";

export function CredentialSignIn() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const handlePasswordSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError("");
    const supabase = createClient();
    const { error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });
    if (error) {
      setError(error.message);
      setLoading(false);
    } else {
      router.push("/dashboard");
      router.refresh();
    }
  };

  const handleVerifyOtp = async (e: FormEvent) => {
    e.preventDefault();
    setVerifying(true);
    setError("");
    const supabase = createClient();
    const { error } = await supabase.auth.verifyOtp({
      email,
      token: otpCode,
      type: "email",
    });
    if (error) {
      setError(error.message);
      setVerifying(false);
    } else {
      router.push("/dashboard");
      router.refresh();
    }
  };

  return { email, setEmail, password, setPassword, otpCode, setOtpCode, error, loading, verifying, handlePasswordSubmit, handleVerifyOtp };
}
