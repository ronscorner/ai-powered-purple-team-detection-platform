import mitreMatrixDataset from "@/data/mitre_matrix.json";
import {
  AttackCategory,
  AtomicApiTest,
  MappedAttackCategory,
  MappedTechnique,
  MitreMatrixDataset,
  MitreTactic,
  Technique
} from "@/lib/types";

export const mitreMatrix = mitreMatrixDataset as MitreMatrixDataset;

export function convertMitreTacticToCategory(tactic: MitreTactic): AttackCategory {
  return {
    id: tactic.shortname,
    name: tactic.name,
    techniques: tactic.techniques.map<Technique>((technique) => ({
      atomicTests: [],
      description: technique.description,
      id: technique.id,
      name: technique.name
    }))
  };
}

export const mitreCategories: AttackCategory[] = mitreMatrix.tactics.map(convertMitreTacticToCategory);

export const mitreTechniqueLookup = new Map(
  mitreMatrix.tactics.flatMap((tactic) =>
    tactic.techniques.map((technique) => [technique.id, { tactic, technique }] as const)
  )
);

export const mitreOrderedTechniqueIds = mitreMatrix.tactics.flatMap((tactic) =>
  tactic.techniques.map((technique) => technique.id)
);

export function normalizeTechniqueId(id: null | string | undefined) {
  return (id ?? "").toUpperCase().trim();
}

export function mapAtomicToMitre(
  categories: AttackCategory[],
  atomicData: Record<string, AtomicApiTest[]>
): MappedAttackCategory[] {
  const atomicLookup = new Map(
    Object.entries(atomicData).map(([techniqueId, tests]) => [normalizeTechniqueId(techniqueId), tests])
  );

  return categories.map((category) => {
    const techniques = category.techniques.map<MappedTechnique>((technique) => {
      const atomicApiTests = atomicLookup.get(normalizeTechniqueId(technique.id)) ?? [];

      return {
        ...technique,
        atomicApiTests,
        atomicTestCount: atomicApiTests.length,
        hasAtomicTests: atomicApiTests.length > 0
      };
    });

    return {
      availableTechniqueCount: techniques.filter((technique) => technique.hasAtomicTests).length,
      id: category.id,
      name: category.name,
      techniques,
      totalAtomicTestCount: techniques.reduce(
        (count, technique) => count + technique.atomicTestCount,
        0
      ),
      totalTechniqueCount: techniques.length
    };
  });
}
