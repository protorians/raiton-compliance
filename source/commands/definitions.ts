import {RaitonCommand} from "raiton/core"
import type {Command} from "commander"
import {ComplianceCliService, type CliResult} from "../cli/service.ts"

function emit(result: CliResult, options: Record<string, any> = {}): void {
  if (result.data !== undefined) {
    if (options.json || options.ci) {
      const payload = Array.isArray(result.data)
        ? {code: result.code, data: result.data}
        : {code: result.code, ...((result.data && typeof result.data === "object") ? result.data as object : {result: result.data})}
      process.stdout.write(JSON.stringify(payload) + "\n")
    } else if (result.message) {
      process.stdout.write(`${result.message}\n`)
    } else if (typeof result.data === "string") {
      process.stdout.write(`${result.data}\n`)
    } else {
      process.stdout.write(JSON.stringify(result.data, null, 2) + "\n")
    }
  } else if (result.message) {
    if (options.json || options.ci) process.stdout.write(JSON.stringify({code: result.code, message: result.message}) + "\n")
    else process.stdout.write(`${result.message}\n`)
  }
  process.exitCode = result.code
}

export abstract class ComplianceDomainCommand extends RaitonCommand {
  protected readonly service: ComplianceCliService

  constructor(cli: Command, workdir: string, appdir = "") {
    super(cli, workdir, appdir)
    this.service = new ComplianceCliService(workdir)
  }

  protected get complianceParent(): Command {
    const existing = this.cli.commands.find(command => command.name() === "compliance")
    if (existing) return existing
    return this.cli
      .command("compliance")
      .description("Conformité exécutable (@raiton/compliance)")
  }

  protected define(parent: Command, name: string, description: string, configure: (command: Command) => void): Command {
    const existing = parent.commands.find(command => command.name() === name)
    if (existing) {
      if ((existing as any).__raitonComplianceCommand) return existing
      const index = parent.commands.indexOf(existing)
      if (index >= 0) (parent.commands as Command[]).splice(index, 1)
    }
    const command = parent.command(name).description(description)
    ;(command as any).__raitonComplianceCommand = true
    configure(command)
    return command
  }

  protected options(command: any): Record<string, any> {
    if (command && typeof command.opts === "function") return command.opts()
    return command && typeof command === "object" ? command : {}
  }

  protected async done(result: CliResult | Promise<CliResult>, options: Record<string, any> = {}): Promise<void> {
    emit(await result, options)
  }
}

export default class ComplianceCommand extends ComplianceDomainCommand {
  readonly name = "compliance"
  readonly description = "Conformité exécutable (@raiton/compliance)"
  readonly version = "0.0.1"

  register(): void {
    const compliance = this.complianceParent

    this.define(compliance, "init", "Initialise @raiton/compliance dans une application Raiton", command => {
      command
        .option("--preset <preset>", "local, team, regulated", "local")
        .option("--capabilities <liste>", "Capacités séparées par des virgules")
        .option("--mode <mode>", "single, multi", "single")
        .option("--adapter <nom>", "Adaptateur (memory)")
        .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize, generic")
        .option("--dialect <dialect>", "postgres, mysql, sqlite", "postgres")
        .option("--directory <dir>", "Répertoire de persistance", "source/database")
        .option("--dry-run", "Aucune écriture")
        .option("--yes", "Mode non interactif")
        .option("--force", "Remplace la configuration existante")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.init(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "doctor", "Diagnostique la configuration, l'adaptateur et les preuves", command => {
      command.option("--json", "Sortie JSON").option("--ci", "Sortie CI")
        .action((cmd: Command) => this.done(this.service.doctor(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "capabilities", "Liste les capacités et leur disponibilité", command => {
      command.option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.capabilities(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "scan", "Scanne classification, rétention, DSR, résidence et contrôles", command => {
      command
        .option("--framework <code>", "GDPR, HIPAA, PCI-DSS, SOC2, ISO27001, AI-ACT, PSD2")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.scan(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "report", "Génère un rapport signé par framework et période", command => {
      command
        .option("--framework <code>", "Framework")
        .option("--from <iso>", "Début de période")
        .option("--to <iso>", "Fin de période")
        .option("--tenant <id>", "Tenant")
        .option("--out <fichier>", "Fichier de sortie JSON")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.report(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "evidence", "Liste, vérifie ou exporte les preuves", command => {
      command
        .option("--verify <id>", "Vérifie une preuve")
        .option("--kind <kind>", "Type de preuve")
        .option("--subject-type <type>", "Type de sujet")
        .option("--subject <id>", "Identifiant du sujet")
        .option("--tenant <id>", "Tenant")
        .option("--limit <nombre>", "Nombre maximal de preuves")
        .option("--out <fichier>", "Fichier de sortie JSON")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.evidence({...this.options(cmd), subjectType: this.options(cmd).subjectType ?? this.options(cmd).subject}), this.options(cmd)))
    })

    this.define(compliance, "dsr", "Crée, suit, traite et clôture une demande DSR", command => {
      command
        .option("--action <action>", "open, verify, process, reject, list, overdue", "list")
        .option("--id <id>", "Demande DSR")
        .option("--type <type>", "access, erasure, portability, objection")
        .option("--requester <id>", "Identifiant du demandeur")
        .option("--requester-type <type>", "data-subject, guardian, agent")
        .option("--email <email>", "Email du demandeur")
        .option("--assignee <id>", "Responsable")
        .option("--basis <legalBasis>", "Base légale")
        .option("--method <method>", "email, document, mfa, agent, manual")
        .option("--verified-by <actor>", "Acteur de vérification")
        .option("--format <format>", "json, csv")
        .option("--reason <reason>", "Motif de rejet")
        .option("--status <status>", "Filtre de statut")
        .option("--overdue", "Liste les demandes en retard")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.dsr(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "classify", "Déclare ou liste les classifications", command => {
      command
        .option("--module <module>", "Module propriétaire")
        .option("--resource <resource>", "Ressource")
        .option("--field <field>", "Champ")
        .option("--level <level>", "public, internal, pii, sensitive, secret")
        .option("--purpose <purpose>", "Finalité")
        .option("--basis <legalBasis>", "Base légale")
        .option("--masking <strategy>", "none, partial, full, email, hash")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.classify(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "retention", "Déclare une politique ou liste les échéances", command => {
      command
        .option("--name <name>", "Nom de la politique")
        .option("--module <module>", "Module")
        .option("--resource <resource>", "Ressource")
        .option("--duration <jours>", "Durée en jours")
        .option("--action <action>", "delete, anonymize, archive")
        .option("--trigger <trigger>", "created, updated, last-access, fixed-date")
        .option("--basis <legalBasis>", "Base légale")
        .option("--policy <id|nom>", "Politique à appliquer")
        .option("--resource-type <type>", "Type de ressource suivie")
        .option("--resource-id <id>", "Identifiant de ressource suivie")
        .option("--occurred-at <iso>", "Date d'origine")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.retention({...this.options(cmd), resourceType: this.options(cmd).resourceType ?? this.options(cmd).resource, resourceId: this.options(cmd).resourceId}), this.options(cmd)))
    })

    this.define(compliance, "residency", "Déclare une règle ou vérifie un transfert", command => {
      command
        .option("--region <region>", "Région source")
        .option("--target <region>", "Région cible à vérifier")
        .option("--allowed <liste>", "Régions autorisées")
        .option("--denied <liste>", "Régions interdites")
        .option("--purpose <purpose>", "Finalité")
        .option("--basis <legalBasis>", "Base légale")
        .option("--enforce", "Mode strict")
        .option("--tenant <id>", "Tenant")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.residency(this.options(cmd)), this.options(cmd)))
    })

    this.define(compliance, "generate", "Génère le schéma SQL et le squelette d'adaptateur", command => {
      command
        .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize, generic", "generic")
        .option("--dialect <dialect>", "postgres, mysql, sqlite", "postgres")
        .option("--out <dir>", "Répertoire de sortie", "source/database")
        .option("--prefix <prefix>", "Préfixe des tables", "")
        .option("--dry-run", "Aucune écriture")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.generate(this.options(cmd)), this.options(cmd)))
    })

    compliance.action((cmd: Command) => this.done(this.service.doctor(this.options(cmd)), this.options(cmd)))
  }
}
