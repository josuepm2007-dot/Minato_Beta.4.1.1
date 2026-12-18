import fs from 'node:fs';
import { Router } from 'express';
import { redactSecrets } from '../cryptoVault.ts';
import { analyzeAndDesignDatabase } from '../dbArchitect.ts';
import {
  ALL_EXECUTION_SEVERITIES,
  ALL_EXECUTION_SOURCES,
  ALL_EXECUTION_STATUSES,
  type ExecutionHistoryStore,
} from '../executionHistory.ts';
import {
  getAllToolchainStatuses,
  runMultiLanguageAudit,
  SUPPORTED_LANGUAGES,
} from '../languageDiagnostics.ts';
import type { ProviderRegistry } from '../providers.ts';
import { hashPayload, resolveOwnerUid, verifyApprovalToken } from '../security.ts';
import type { StudioStore } from '../studioStore.ts';
import type {
  MinatoAutonomousRepairEngine,
  MinatoAutonomousSupervisor,
} from '../supervisor.ts';
import type {
  ExecutionOutcome,
  ExecutionSeverity,
  ExecutionSource,
  ExecutionStatus,
  IncidentResolutionStatus,
  IntelligenceFilterQuery,
  IntelligenceSeverity,
} from '../types.ts';
import {
  intelligenceClientErrorSchema,
  intelligenceDbDesignSchema,
  intelligenceRepairSchema,
  parseWithSchema,
} from '../validation.ts';
import type { WorkspaceManager } from '../workspace.ts';
import { applyClientProviderConfigsSafe } from './providers.ts';

export function createIntelligenceRouter(params: {
  supervisor: MinatoAutonomousSupervisor;
  repairEngine: MinatoAutonomousRepairEngine;
  providers: ProviderRegistry;
  studioStore: StudioStore;
  workspace: WorkspaceManager;
  executionHistory?: ExecutionHistoryStore;
}): Router {
  const router = Router();
  const {
    supervisor,
    repairEngine,
    providers,
    studioStore,
    workspace,
    executionHistory,
  } = params;

  router.get('/logs', (req, res) => {
    const query: IntelligenceFilterQuery = {
      agentName: typeof req.query.agentName === 'string' ? req.query.agentName : undefined,
      providerName:
        typeof req.query.providerName === 'string' ? req.query.providerName : undefined,
      modelId: typeof req.query.modelId === 'string' ? req.query.modelId : undefined,
      errorType: typeof req.query.errorType === 'string' ? req.query.errorType : undefined,
      severity:
        typeof req.query.severity === 'string' &&
        ['info', 'warning', 'error', 'critical'].includes(req.query.severity)
          ? (req.query.severity as IntelligenceSeverity)
          : undefined,
      finalStatus:
        typeof req.query.finalStatus === 'string' &&
        ['pending', 'diagnosing', 'repairing', 'verifying', 'resolved', 'escalated'].includes(
          req.query.finalStatus
        )
          ? (req.query.finalStatus as IncidentResolutionStatus)
          : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 200,
    };

    const incidents = supervisor.logs.listIncidents(query);
    const all = supervisor.logs.listIncidents({ limit: 500 });
    const distinct = {
      agentNames: Array.from(new Set(all.map((r) => r.agentName))).sort(),
      providerNames: Array.from(new Set(all.map((r) => r.providerName))).sort(),
      modelIds: Array.from(new Set(all.map((r) => r.modelId))).sort(),
      errorTypes: Array.from(new Set(all.map((r) => r.errorType))).sort(),
    };

    res.json({
      incidents,
      stats: supervisor.logs.getStatsSummary(),
      distinct,
    });
  });

  router.get('/executions', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const rawOutcome = typeof req.query.outcome === 'string' ? req.query.outcome : '';
    const rawStatus = typeof req.query.status === 'string' ? req.query.status : '';
    const rawSeverity = typeof req.query.severity === 'string' ? req.query.severity : '';
    const rawSource = typeof req.query.source === 'string' ? req.query.source : '';
    const outcome: ExecutionOutcome | undefined =
      rawOutcome === 'good' || rawOutcome === 'bad' || rawOutcome === 'active'
        ? rawOutcome
        : undefined;
    const status: ExecutionStatus | undefined = ALL_EXECUTION_STATUSES.includes(
      rawStatus as ExecutionStatus
    )
      ? (rawStatus as ExecutionStatus)
      : undefined;
    const severity: ExecutionSeverity | undefined = ALL_EXECUTION_SEVERITIES.includes(
      rawSeverity as ExecutionSeverity
    )
      ? (rawSeverity as ExecutionSeverity)
      : undefined;
    const source: ExecutionSource | undefined = ALL_EXECUTION_SOURCES.includes(
      rawSource as ExecutionSource
    )
      ? (rawSource as ExecutionSource)
      : undefined;

    if (!executionHistory) {
      res.json({
        entries: [],
        totalCount: 0,
        page: 1,
        pageSize: 50,
        summary: {
          total: 0,
          good: 0,
          bad: 0,
          active: 0,
          success: 0,
          recovered: 0,
          completedWithWarnings: 0,
          failed: 0,
          blocked: 0,
          cancelled: 0,
          totalRetries: 0,
          totalProviderSwitches: 0,
          avgDurationMs: 0,
          distinct: { agents: [], providers: [], models: [], projects: [], severities: [] },
        },
      });
      return;
    }

    const pageNum = req.query.page ? Number(req.query.page) : 1;
    const pageSizeNum = req.query.pageSize
      ? Number(req.query.pageSize)
      : req.query.limit
        ? Number(req.query.limit)
        : 60;

    const paged = executionHistory.listPaged({
      ownerUid,
      outcome,
      status,
      severity,
      source,
      agentName:
        typeof req.query.agentName === 'string' ? req.query.agentName : undefined,
      providerName:
        typeof req.query.providerName === 'string' ? req.query.providerName : undefined,
      modelId: typeof req.query.modelId === 'string' ? req.query.modelId : undefined,
      projectPath:
        typeof req.query.projectPath === 'string' ? req.query.projectPath : undefined,
      runId: typeof req.query.runId === 'string' ? req.query.runId : undefined,
      dateFrom: typeof req.query.dateFrom === 'string' ? req.query.dateFrom : undefined,
      dateTo: typeof req.query.dateTo === 'string' ? req.query.dateTo : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      page: Number.isFinite(pageNum) ? pageNum : 1,
      pageSize: Number.isFinite(pageSizeNum) ? pageSizeNum : 60,
    });
    const summary = executionHistory.getSummary(ownerUid);
    res.json({
      entries: paged.entries,
      totalCount: paged.totalCount,
      page: paged.page,
      pageSize: paged.pageSize,
      summary,
    });
  });

  router.get('/executions/stream', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    if (executionHistory) {
      const initialEntries = executionHistory.list({ ownerUid, limit: 60 });
      const summary = executionHistory.getSummary(ownerUid);
      if (!res.writableEnded) {
        res.write(
          `data: ${JSON.stringify({ event: 'executions_snapshot', entries: initialEntries, summary })}\n\n`
        );
      }
    }

    const unsubscribe = executionHistory
      ? executionHistory.subscribe((entry) => {
          if (res.writableEnded) return;
          if ((entry.ownerUid || 'local') !== ownerUid) return;
          const summary = executionHistory.getSummary(ownerUid);
          res.write(
            `data: ${JSON.stringify({ event: 'execution_upsert', entry, summary })}\n\n`
          );
        })
      : () => {};

    const keepalive = setInterval(() => {
      if (!res.writableEnded) {
        res.write(`: keepalive\n\n`);
      }
    }, 15_000);

    const cleanup = () => {
      clearInterval(keepalive);
      unsubscribe();
      if (!res.writableEnded) res.end();
    };

    req.on('close', cleanup);
    req.on('aborted', cleanup);
  });

  router.get('/logs/stream', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');

    const unsubscribe = supervisor.logs.subscribe((record) => {
      if (!res.writableEnded) {
        res.write(`data: ${JSON.stringify({ event: 'incident', record })}\n\n`);
      }
    });

    const keepalive = setInterval(() => {
      if (!res.writableEnded) {
        res.write(`: keepalive\n\n`);
      }
    }, 15_000);

    const cleanup = () => {
      clearInterval(keepalive);
      unsubscribe();
      if (!res.writableEnded) res.end();
    };

    req.on('close', cleanup);
    req.on('aborted', cleanup);
  });

  router.get('/logs/:id', (req, res) => {
    const incident = supervisor.logs.getIncident(req.params.id);
    if (!incident) {
      res.status(404).json({ error: 'Incidente no encontrado.' });
      return;
    }
    res.json({ incident });
  });

  router.post('/client-error', (req, res) => {
    try {
      const parsed = parseWithSchema(intelligenceClientErrorSchema, req.body || {});
      const detail = parsed.stack
        ? `${parsed.message}\n${parsed.stack.slice(0, 2000)}`
        : parsed.message;
      const obs = supervisor.observeIncident({
        agentName: 'Frontend UI',
        operation: parsed.operation || 'client_runtime',
        componentOrFile: parsed.component.startsWith('ui:')
          ? parsed.component
          : `ui:${parsed.component}`,
        rawError: detail,
      });
      res.json({ ok: true, incident: obs.record, diagnosis: obs.diagnosis });
    } catch (err: unknown) {
      res.status(400).json({
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      });
    }
  });

  router.post('/repair/preview', async (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const parsed = parseWithSchema(intelligenceRepairSchema, req.body || {});
      if (Array.isArray(parsed.providerConfigs)) {
        applyClientProviderConfigsSafe(providers, parsed.providerConfigs, ownerUid);
      }
      const settings = studioStore.getSettings(ownerUid);
      const preview = await repairEngine.stageRepairPreview({
        incidentId: parsed.incidentId,
        taskDescription: parsed.taskDescription,
        projectPath: parsed.projectPath,
        ownerUid,
        freeModeOnly: settings.freeModeOnly,
        allowPaid: Boolean(parsed.allowPaid),
        maxConsultedModels: parsed.maxConsultedModels ?? 3,
      });
      res.json({ ok: true, ...preview });
    } catch (err: unknown) {
      res.status(400).json({
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      });
    }
  });

  router.post('/repair', async (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const parsed = parseWithSchema(intelligenceRepairSchema, req.body || {});
      if (Array.isArray(parsed.providerConfigs)) {
        applyClientProviderConfigsSafe(providers, parsed.providerConfigs, ownerUid);
      }

      const wantsMutation = Boolean(parsed.approvedWrite || parsed.approvedExec);
      if (wantsMutation) {
        if (!parsed.approvalToken) {
          res.status(403).json({
            error: 'Se requiere aprobación explícita (approvalToken) para aplicar reparaciones al proyecto.',
          });
          return;
        }
        const expectedDigest = hashPayload({
          incidentId: parsed.incidentId || '',
          projectPath: parsed.projectPath || '',
          approvedWrite: Boolean(parsed.approvedWrite),
          approvedExec: Boolean(parsed.approvedExec),
        });
        if (
          !verifyApprovalToken(
            parsed.approvalToken,
            'intelligence_repair',
            expectedDigest
          )
        ) {
          res.status(403).json({
            error: 'Token de aprobación inválido o expirado para autorreparación.',
          });
          return;
        }
      }

      const settings = studioStore.getSettings(ownerUid);
      const result = await repairEngine.runRepairCycle({
        incidentId: parsed.incidentId,
        taskDescription: parsed.taskDescription,
        projectPath: parsed.projectPath,
        ownerUid,
        freeModeOnly: settings.freeModeOnly,
        allowPaid: Boolean(parsed.allowPaid),
        approvedWrite: Boolean(parsed.approvedWrite),
        approvedExec: Boolean(parsed.approvedExec),
        expectedPatchHash: parsed.expectedPatchHash,
        maxConsultedModels: parsed.maxConsultedModels ?? 3,
      });

      res.json({ ok: true, ...result });
    } catch (err: unknown) {
      res.status(400).json({
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      });
    }
  });

  router.get('/export', (req, res) => {
    const rawFormat = String(req.query.format || 'json').toLowerCase();
    const format: 'json' | 'jsonl' | 'markdown' | 'html' =
      rawFormat === 'jsonl' || rawFormat === 'markdown' || rawFormat === 'html'
        ? rawFormat
        : 'json';

    const query: IntelligenceFilterQuery = {
      agentName: typeof req.query.agentName === 'string' ? req.query.agentName : undefined,
      providerName:
        typeof req.query.providerName === 'string' ? req.query.providerName : undefined,
      modelId: typeof req.query.modelId === 'string' ? req.query.modelId : undefined,
      errorType: typeof req.query.errorType === 'string' ? req.query.errorType : undefined,
      severity:
        typeof req.query.severity === 'string' &&
        ['info', 'warning', 'error', 'critical'].includes(req.query.severity)
          ? (req.query.severity as IntelligenceSeverity)
          : undefined,
      finalStatus:
        typeof req.query.finalStatus === 'string' &&
        ['pending', 'diagnosing', 'repairing', 'verifying', 'resolved', 'escalated'].includes(
          req.query.finalStatus
        )
          ? (req.query.finalStatus as IncidentResolutionStatus)
          : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 200,
    };

    const incidentId =
      typeof req.query.incidentId === 'string' ? req.query.incidentId.trim() : undefined;
    const exported = supervisor.logs.exportReport(format, { ...query, incidentId });

    if (req.query.download === '1' || req.query.download === 'true') {
      res.setHeader('Content-Type', exported.mimeType);
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="${exported.filename}"`
      );
      res.send(exported.content);
      return;
    }

    res.json(exported);
  });

  router.get('/gemini-package', async (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const incidentId =
        typeof req.query.incidentId === 'string' ? req.query.incidentId.trim() : undefined;
      const activeProject = workspace.getActivePath(ownerUid) || '';
      const attributions = activeProject
        ? workspace.listAttributions(activeProject, ownerUid).map((a) => ({
            path: a.path,
            status: a.status,
            summary: a.summary,
          }))
        : [];
      const availableProviders = providers
        .listPublic(ownerUid)
        .filter((p) => p.enabled)
        .map((p) => `${p.name}:${p.model} (${p.accessTier || p.tier || 'std'})`);
      const toolchains = await getAllToolchainStatuses();
      const pkg = supervisor.logs.buildGeminiDiagnosticPackage({
        incidentId,
        activeProjectPath: activeProject,
        availableProviders,
        attributions,
        checkpoints: supervisor.continuity.listCheckpoints(15, ownerUid).map((cp) => ({
          id: cp.id,
          runId: cp.runId,
          status: cp.status,
          currentRound: cp.currentRound,
          maxRounds: cp.maxRounds,
          cancelledByUser: cp.cancelledByUser,
        })),
        toolchains,
      });

      if (req.query.download === '1' || req.query.download === 'true') {
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="minato-gemini-diagnostic-package.json"`
        );
        res.send(JSON.stringify(pkg, null, 2));
        return;
      }

      res.json({ package: pkg });
    } catch (err: unknown) {
      res.status(400).json({
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      });
    }
  });

  router.get('/checkpoints', (req, res) => {
    const ownerUid = resolveOwnerUid(req);
    const limit = req.query.limit ? Number(req.query.limit) : 50;
    res.json({ checkpoints: supervisor.continuity.listCheckpoints(limit, ownerUid) });
  });

  router.post('/languages/audit', async (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const body = (req.body || {}) as { projectPath?: string };
      const toolchains = await getAllToolchainStatuses();
      const targetRoot = body.projectPath?.trim()
        ? workspace.authorizeProject(body.projectPath, ownerUid)
        : workspace.getActivePath(ownerUid);

      if (!targetRoot || !fs.existsSync(targetRoot)) {
        res.json({
          supportedLanguages: SUPPORTED_LANGUAGES.map((l) => l.language),
          toolchains,
          audit: null,
          note: 'No hay un proyecto activo seleccionado; se muestran los estados reales de herramientas del entorno.',
        });
        return;
      }

      const audit = await runMultiLanguageAudit(workspace, targetRoot, 250);
      res.json({
        supportedLanguages: SUPPORTED_LANGUAGES.map((l) => l.language),
        toolchains,
        audit,
      });
    } catch (err: unknown) {
      res.status(400).json({
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      });
    }
  });

  router.post('/db/design', (req, res) => {
    try {
      const ownerUid = resolveOwnerUid(req);
      const parsed = parseWithSchema(intelligenceDbDesignSchema, req.body || {});
      const result = analyzeAndDesignDatabase({
        dialect: parsed.dialect,
        tables: parsed.tables,
        orm: parsed.orm,
        isProductionTarget: parsed.isProductionTarget,
      });

      let savedFile: string | null = null;
      if (parsed.applyToWorkspace) {
        const activeRoot = workspace.getActivePath(ownerUid);
        if (!activeRoot) {
          res.status(400).json({
            error: 'Selecciona o crea un proyecto antes de guardar migraciones en el workspace.',
          });
          return;
        }
        const relPath =
          parsed.targetRelativePath?.trim() ||
          (parsed.dialect === 'mongodb' ? 'schema/schema.mongodb.js' : `schema/migration.${parsed.dialect}.sql`);
        if (!parsed.approvalToken) {
          res.status(403).json({
            error: 'Se requiere token de aprobación (db_migration_apply) para escribir migraciones en el proyecto.',
          });
          return;
        }
        const expectedDigest = hashPayload({
          dialect: parsed.dialect,
          targetRelativePath: relPath,
        });
        if (
          !verifyApprovalToken(
            parsed.approvalToken,
            'db_migration_apply',
            expectedDigest
          )
        ) {
          res.status(403).json({
            error: 'Token de aprobación inválido o expirado para guardar esquema/migración.',
          });
          return;
        }

        const content = `${result.ddlSql}\n\n${result.migrationSql}\n`;
        const full = workspace.safePath(relPath, activeRoot, false, ownerUid);
        if (fs.existsSync(full)) {
          workspace.saveFile(
            relPath,
            content,
            true,
            activeRoot,
            {
              agentId: 'db-architect',
              agentName: 'MINATO DB Architect',
              summary: `Actualizada migración ${relPath} (${parsed.dialect})`,
            },
            ownerUid
          );
        } else {
          workspace.createFile(
            relPath,
            content,
            true,
            activeRoot,
            {
              agentId: 'db-architect',
              agentName: 'MINATO DB Architect',
              summary: `Creada migración ${relPath} (${parsed.dialect})`,
            },
            ownerUid
          );
        }
        savedFile = relPath;
      }

      supervisor.logInfo({
        agentName: 'DB Architect',
        operation: `db_design_${parsed.dialect}`,
        componentOrFile: savedFile || 'schema-designer',
        message: `Diseño generado para ${parsed.dialect} (${parsed.tables.length} tabla(s), ${result.integrityWarnings.length} advertencia(s)).`,
      });

      res.json({ ok: true, result, savedFile });
    } catch (err: unknown) {
      res.status(400).json({
        error: redactSecrets(err instanceof Error ? err.message : String(err)),
      });
    }
  });

  return router;
}
