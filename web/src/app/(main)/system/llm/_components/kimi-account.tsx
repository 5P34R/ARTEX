"use client";

import * as React from "react";

import { ExternalLinkIcon, Loader2Icon, LogOutIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { KimiAccount } from "@/lib/types";

export function KimiAccountPicker({
  accountId,
  onAccountChange,
  onPickModel,
}: {
  accountId: string;
  onAccountChange: (id: string) => void;
  onPickModel: (model: string) => void;
}) {
  const [accounts, setAccounts] = React.useState<KimiAccount[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState(false);
  const [session, setSession] = React.useState<{ id: string; url: string; code: string } | null>(null);
  const [models, setModels] = React.useState<{ id: string; name: string }[]>([]);
  const [loadingModels, setLoadingModels] = React.useState(false);

  const reload = React.useCallback(async () => {
    try {
      const r = await api.kimiAccounts();
      setAccounts(r.accounts);
      return r.accounts;
    } catch (e) {
      toast.error(t("Could not load Kimi accounts: {error}", { error: (e as Error).message }));
      return [];
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void reload();
  }, [reload]);

  React.useEffect(() => {
    if (!session) return;
    let stopped = false;
    const poll = async () => {
      try {
        const r = await api.kimiSigninStatus(session.id);
        if (stopped) return;
        if (r.status === "complete" && r.account) {
          setSession(null);
          await reload();
          onAccountChange(r.account.id);
          toast.success(t("Signed in to Kimi Code"));
        } else if (r.status === "error") {
          setSession(null);
          toast.error(t("Kimi Code sign-in failed: {error}", { error: r.error ?? t("unknown error") }));
        }
      } catch (e) {
        if (!stopped) {
          setSession(null);
          toast.error(t("Kimi Code sign-in failed: {error}", { error: (e as Error).message }));
        }
      }
    };
    const timer = window.setInterval(() => void poll(), 2000);
    void poll();
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [session, reload, onAccountChange]);

  const selected = accounts.find((a) => a.id === accountId);

  async function signIn() {
    if (busy) return;
    setBusy(true);
    try {
      const r = await api.kimiSignin();
      setSession({ id: r.session_id, url: r.verification_url, code: r.user_code });
      const tab = window.open(r.verification_url, "_blank");
      if (tab) tab.opener = null;
    } catch (e) {
      toast.error(t("Could not start Kimi Code sign-in: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  async function signOut(a: KimiAccount) {
    if (busy) return;
    setBusy(true);
    try {
      await api.kimiSignout(a.id);
      await reload();
      toast.success(t("Signed out of Kimi Code"));
    } catch (e) {
      toast.error(t("Sign-out failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  async function loadModels() {
    if (!accountId || loadingModels) return;
    setLoadingModels(true);
    try {
      const r = await api.kimiModels(accountId);
      if (r.ok && r.models && r.models.length > 0) setModels(r.models);
      else toast.error(t("Failed to load models: {error}", { error: r.error ?? t("no models returned") }));
    } catch (e) {
      toast.error(t("Failed to load models: {error}", { error: (e as Error).message }));
    } finally {
      setLoadingModels(false);
    }
  }

  return (
    <div className="grid gap-3 rounded-md border p-3">
      <div className="flex items-center justify-between gap-2">
        <Label>{t("Kimi Code account")}</Label>
        {loading && <Loader2Icon className="size-4 animate-spin text-muted-foreground" />}
      </div>

      {accounts.length > 0 && (
        <Select value={accountId} onValueChange={onAccountChange}>
          <SelectTrigger>
            <SelectValue placeholder={t("Choose an account")} />
          </SelectTrigger>
          <SelectContent>
            {accounts.map((a) => (
              <SelectItem key={a.id} value={a.id}>
                {a.email || t("Kimi account #{id}", { id: a.id })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}

      {selected && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <Badge
            variant="outline"
            className={
              selected.status === "active"
                ? "border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
                : "border-muted-foreground/40 text-muted-foreground"
            }
          >
            {selected.status === "active" ? t("Signed in") : t("Signed out")}
          </Badge>
          {selected.last_error && <span className="text-muted-foreground text-xs">{selected.last_error}</span>}
          <div className="ml-auto flex gap-2">
            {selected.status === "needs_signin" ? (
              <Button type="button" size="sm" variant="outline" disabled={busy} onClick={signIn}>
                {t("Sign in again")}
              </Button>
            ) : (
              <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => signOut(selected)}>
                <LogOutIcon /> {t("Sign out")}
              </Button>
            )}
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" disabled={busy} onClick={signIn}>
          {busy ? <Loader2Icon className="animate-spin" /> : <ExternalLinkIcon />}
          {accounts.length === 0 ? t("Sign in with Kimi Code") : t("Add another Kimi account")}
        </Button>
        {accountId && (
          <Button type="button" size="sm" variant="outline" disabled={loadingModels} onClick={loadModels}>
            {loadingModels ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
            {t("Load models")}
          </Button>
        )}
      </div>

      {session && (
        <div className="grid gap-2 rounded-md bg-muted/50 p-3">
          <p className="text-sm">{t("Open the Kimi sign-in page and enter this code:")}</p>
          <div className="flex gap-2">
            <Input
              readOnly
              value={session.code}
              className="font-mono text-lg tracking-widest"
              onFocus={(e) => e.target.select()}
            />
            <Button type="button" size="sm" variant="outline" asChild>
              <a href={session.url} target="_blank" rel="noreferrer">
                <ExternalLinkIcon /> {t("Open")}
              </a>
            </Button>
          </div>
          <p className="flex items-center gap-2 text-muted-foreground text-xs">
            <Loader2Icon className="size-3 animate-spin" />{" "}
            {t("Waiting for authorization; this panel updates automatically.")}
          </p>
        </div>
      )}

      {models.length > 0 && (
        <div className="flex max-h-40 flex-wrap gap-1 overflow-y-auto">
          {models.map((m) => (
            <Button
              key={m.id}
              type="button"
              size="sm"
              variant="secondary"
              className="font-mono text-xs"
              onClick={() => onPickModel(m.id)}
            >
              {m.name}
            </Button>
          ))}
        </div>
      )}

      <p className="text-muted-foreground text-xs">
        {t(
          "Uses your Kimi Code subscription through device OAuth. Requests count against the subscription's usage limits, not API credits.",
        )}
      </p>
    </div>
  );
}
